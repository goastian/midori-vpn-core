package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/goastian/midori-vpn-core/internal/api"
	"github.com/goastian/midori-vpn-core/internal/auth"
	"github.com/goastian/midori-vpn-core/internal/clientpki"
	"github.com/goastian/midori-vpn-core/internal/config"
	"github.com/goastian/midori-vpn-core/internal/control"
	"github.com/goastian/midori-vpn-core/internal/dataencryption"
	"github.com/goastian/midori-vpn-core/internal/db"
	"github.com/goastian/midori-vpn-core/internal/desiredstate"
	"github.com/goastian/midori-vpn-core/internal/fleetauth"
	"github.com/goastian/midori-vpn-core/internal/httpx"
	"github.com/goastian/midori-vpn-core/internal/management"
	"github.com/goastian/midori-vpn-core/internal/masque"
	"github.com/goastian/midori-vpn-core/internal/nodeauth"
	"github.com/goastian/midori-vpn-core/internal/nodeplane"
	"github.com/goastian/midori-vpn-core/internal/observability"
	"github.com/goastian/midori-vpn-core/internal/proxy"
	"github.com/goastian/midori-vpn-core/internal/proxytoken"
	"github.com/goastian/midori-vpn-core/internal/respond"
	"github.com/goastian/midori-vpn-core/internal/wg"
	"github.com/google/uuid"
)

const coreVersion = "2.0.0"

func main() {
	cfg := config.Load()
	respond.SetAppEnv(cfg.AppEnv)
	var managementTLS *tls.Config
	if cfg.ManagementBackendAddr != "" {
		var err error
		managementTLS, err = management.NewTLSConfig(
			cfg.ManagementBackendTLSCert, cfg.ManagementBackendTLSKey,
			cfg.ManagementBackendClientCA, cfg.ManagementBackendAllowedClientURI,
		)
		if err != nil {
			log.Fatalf("failed to initialize local management TLS: %v", err)
		}
	}
	var clientCertificateAuthority *clientpki.Authority
	if cfg.VPNClientCACert != "" {
		var err error
		clientCertificateAuthority, err = clientpki.LoadAuthority(
			cfg.VPNClientCACert, cfg.VPNClientCAKey,
			time.Duration(cfg.VPNClientCertTTLHours)*time.Hour, cfg.VPNClientCRLURL,
		)
		if err != nil {
			log.Fatalf("failed to initialize client certificate authority: %v", err)
		}
	}
	verifier, err := nodeauth.NewVerifier(cfg.NodeAuthorizedKeys, cfg.NodeRevokedIDs, cfg.NodeAuthRedisURL)
	if err != nil {
		log.Fatalf("failed to initialize node signature verifier: %v", err)
	}
	defer verifier.Close()
	var transportVerifier *proxytoken.Verifier
	if cfg.TransportTokenIssuer != "" {
		transportVerifier, err = proxytoken.NewVerifier(
			cfg.TransportTokenIssuer, cfg.TransportTokenAuthorizedKeys,
			cfg.AllowLegacyHMACTransportTokens, cfg.CredentialSigningSecret,
		)
		if err != nil {
			log.Fatalf("failed to initialize transport credential verifier: %v", err)
		}
	}

	// Initialize core HTTP client with TLS settings
	var managementIdentity []string
	if cfg.ManagementTLSClientCert != "" || cfg.ManagementTLSClientKey != "" {
		managementIdentity = []string{cfg.ManagementTLSClientCert, cfg.ManagementTLSClientKey}
	}
	if err := control.InitCoreClient(cfg.CoreTLSSkipVerify, cfg.CoreAllowHTTP, cfg.CoreAllowedHosts, cfg.ManagementTLSCA, managementIdentity...); err != nil {
		log.Fatalf("failed to initialize Core management client: %v", err)
	}
	defer control.CloseCoreClient()
	if err := control.ConfigureCoreLocalRoutes(cfg.ManagementTLSLocalRoutes); err != nil {
		log.Fatalf("failed to configure Core local management routing: %v", err)
	}
	if cfg.ControlNodeID != "" {
		if err := control.InitCoreSigningIdentity(cfg.ControlNodeID, cfg.ControlNodePrivateKey); err != nil {
			log.Fatalf("failed to initialize Control signing identity: %v", err)
		}
		desiredSigner, err := desiredstate.NewSigner(cfg.ControlNodeID, cfg.ControlNodePrivateKey)
		if err != nil {
			log.Fatalf("failed to initialize desired state signing identity: %v", err)
		}
		desiredVerifier, err := desiredstate.NewVerifier(cfg.NodeAuthorizedKeys)
		if err != nil || !desiredVerifier.Trusts(cfg.ControlNodeID, desiredSigner.PublicKey()) {
			log.Fatal("desired state signing identity must match its NODE_AUTHORIZED_KEYS trust entry")
		}
		if cfg.AuthentikClientID != "" {
			transportSigner, signerErr := proxytoken.NewSigner(cfg.ControlNodeID, cfg.TransportTokenIssuer, cfg.ControlNodePrivateKey)
			if signerErr != nil || transportVerifier == nil || !transportVerifier.Trusts(cfg.ControlNodeID, transportSigner.PublicKey()) {
				log.Fatal("transport credential signing identity must match its TRANSPORT_TOKEN_AUTHORIZED_KEYS trust entry")
			}
		}
	}

	shutdownCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	manager, err := wg.NewManager(cfg)
	if err != nil {
		log.Fatalf("failed to initialize WireGuard manager: %v", err)
	}
	defer manager.Close()

	var nodeReporter *nodeplane.Reporter
	var nodeClient *nodeplane.Client
	if cfg.NodeControlURL != "" {
		nodeID, err := uuid.Parse(cfg.CoreNodeID)
		if err != nil {
			log.Fatalf("failed to parse enrolled Core node ID: %v", err)
		}
		identity, err := fleetauth.LoadOrCreateIdentity(cfg.CoreNodeStateDir, nodeID)
		if err != nil {
			log.Fatalf("failed to initialize enrolled Core node identity: %v", err)
		}
		nodeHTTPClient, err := httpx.NewClientWithAdditionalCA(15*time.Second, cfg.ManagementTLSCA, managementIdentity...)
		if err != nil {
			log.Fatalf("failed to initialize node management TLS: %v", err)
		}
		if err := httpx.ConfigureManagementLocalRoutes(nodeHTTPClient, cfg.ManagementTLSLocalRoutes); err != nil {
			log.Fatalf("failed to configure node local management routing: %v", err)
		}
		nodeClient, err = nodeplane.NewClient(cfg.NodeControlURL, identity, nodeHTTPClient, cfg.AppEnv == "development")
		if err != nil {
			log.Fatalf("failed to initialize node-to-Control client: %v", err)
		}
		secretFingerprints, err := desiredstate.ParseSecretFingerprints(cfg.NodeSecretFingerprints)
		if err != nil {
			log.Fatalf("failed to parse node secret fingerprints: %v", err)
		}
		localTransports := map[string]bool{
			"wireguard": true,
			"wss":       cfg.WSSTunnelEnabled,
			"masque":    cfg.MasqueEnabled,
			"proxy":     cfg.ProxyEnabled,
		}
		externalTransports, err := desiredstate.ParseExternalTransports(cfg.NodeExternalTransports)
		if err != nil {
			log.Fatalf("failed to parse external node transports: %v", err)
		}
		for protocol := range externalTransports {
			localTransports[protocol] = true
		}
		transportClusterID, _ := uuid.Parse(cfg.TransportClusterID)
		activator, err := desiredstate.NewActivator(
			cfg.CoreNodeStateDir, nodeID, coreVersion, cfg.NodeAuthorizedKeys,
			desiredstate.LocalCapabilities{ClusterID: transportClusterID, Transports: localTransports, SecretFingerprints: secretFingerprints}, manager,
		)
		if err != nil {
			log.Fatalf("failed to initialize signed desired state: %v", err)
		}
		if err := activator.LoadLastKnownGood(); err != nil {
			log.Fatalf("failed to restore last-known-good desired state: %v", err)
		}
		cfg.RuntimePolicy = activator
		nodeReporter, err = nodeplane.NewReporter(
			nodeClient, manager, coreVersion, cfg.CoreNodeMaxPeers,
			cfg.CoreNodeEnrollmentTokenFile,
			func(reportErr error) {
				if reportErr != nil {
					slog.Warn("Core node report failed", "node_id", nodeID, "error", reportErr)
					return
				}
				slog.Debug("Core node report accepted", "node_id", nodeID)
			},
		)
		if err != nil {
			log.Fatalf("failed to initialize Core node reporter: %v", err)
		}
		nodeReporter.SetDesiredState(activator)
	}

	// Optional: connect to PostgreSQL + JWKS if DATABASE_URL is set
	var router http.Handler
	var observabilityHandler http.Handler
	var proxyServer *proxy.Server
	if cfg.DatabaseURL != "" && cfg.AuthentikClientID != "" {
		pool, err := db.Connect(shutdownCtx, cfg)
		if err != nil {
			log.Fatalf("failed to connect to database: %v", err)
		}
		defer pool.Close()
		dataCipher, err := dataencryption.New(cfg.ControlDataEncryptionKey)
		if err != nil {
			log.Fatalf("failed to initialize Control data encryption: %v", err)
		}
		backfill, err := db.BackfillPresharedKeys(shutdownCtx, pool, dataCipher)
		if err != nil {
			log.Fatalf("failed to encrypt legacy preshared keys: %v", err)
		}
		slog.Info("legacy preshared key encryption completed",
			"peers", backfill.Peers,
			"peer_operations", backfill.PeerOperations,
			"mesh_members", backfill.MeshMembers)

		jwks, err := auth.NewJWKSProviderWithContext(shutdownCtx, cfg)
		if err != nil {
			log.Fatalf("failed to initialize JWKS provider: %v", err)
		}
		defer jwks.Close()

		slog.Info("Control API enabled", "auth", "PostgreSQL + Authentik")
		router = api.NewRouterWithDB(cfg, manager, pool, jwks, verifier, clientCertificateAuthority, transportVerifier, dataCipher)
		if cfg.AstianPaymentURL != "" {
			billingHandler := control.NewHandlerWithMeshAndDataEncryption(pool, cfg, manager, nil, dataCipher)
			go billingHandler.RunBillingReconciliation(shutdownCtx)
		}
		observabilityHandler = api.NewObservabilityHandler(manager, pool)

		if cfg.ProxyEnabled {
			proxyServer = proxy.NewWithDB(cfg, pool, transportVerifier)
		}
	} else {
		slog.Info("Control API disabled", "reason", "no DATABASE_URL or AUTHENTIK_CLIENT_ID")
		router = api.NewRouter(cfg, manager, verifier, transportVerifier)
		observabilityHandler = api.NewObservabilityHandler(manager, nil)
		if cfg.ProxyEnabled {
			proxyServer = proxy.New(cfg, transportVerifier)
		}
	}
	if proxyServer != nil {
		if cfg.ProxyDeviceAccessRequired {
			serverID, _ := uuid.Parse(cfg.ProxyServerID)
			clusterID, _ := uuid.Parse(cfg.TransportClusterID)
			proxyServer.RequireDeviceAccess(shutdownCtx, func(ctx context.Context, token string) (bool, error) {
				return nodeClient.CheckProxyAccess(ctx, serverID, clusterID, token)
			})
			proxyServer.SetDataMeter(func(ctx context.Context, token string, bytes int64) (int64, error) {
				return nodeClient.ChargeProxyData(ctx, serverID, clusterID, token, bytes)
			})
		}
		go func() {
			if err := proxyServer.Start(shutdownCtx); err != nil {
				slog.Error("proxy server stopped", "error", err)
			}
		}()
	}
	var observabilityServer *http.Server
	var observabilityErrCh chan error
	if cfg.ObservabilityMTLSPort != 0 {
		observabilityServer, err = observability.NewServer(
			fmt.Sprintf(":%d", cfg.ObservabilityMTLSPort),
			cfg.ObservabilityTLSCert, cfg.ObservabilityTLSKey,
			cfg.ObservabilityClientCA, cfg.ObservabilityAllowedClientURI,
			observabilityHandler,
		)
		if err != nil {
			log.Fatalf("failed to initialize private observability listener: %v", err)
		}
		observabilityErrCh = make(chan error, 1)
		go func() {
			serveErr := observabilityServer.ListenAndServeTLS("", "")
			if errors.Is(serveErr, http.ErrServerClosed) {
				serveErr = nil
			}
			observabilityErrCh <- serveErr
		}()
		slog.Info("private mTLS observability listening", "port", cfg.ObservabilityMTLSPort)
	}

	addr := fmt.Sprintf(":%s", cfg.Port)
	slog.Info("MidoriVPN listening", "addr", addr)

	publicRouter := router
	var managementServer *http.Server
	var managementErrCh chan error
	if managementTLS != nil {
		managementServer = httpx.NewAPIServer(cfg.ManagementBackendAddr,
			api.ManagementHandler(cfg.DeploymentProfile, router, verifier))
		managementServer.TLSConfig = managementTLS
		managementServer.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
		publicRouter = api.WithoutManagement(router)
		managementErrCh = make(chan error, 1)
		go func() {
			serveErr := managementServer.ListenAndServeTLS("", "")
			if errors.Is(serveErr, http.ErrServerClosed) {
				serveErr = nil
			}
			managementErrCh <- serveErr
		}()
		slog.Info("local mTLS management backend listening", "addr", cfg.ManagementBackendAddr)
	}
	srv := httpx.NewAPIServer(addr, publicRouter)
	stopManagement := func() {
		if managementServer != nil {
			shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := managementServer.Shutdown(shutdown); err != nil {
				slog.Error("management backend shutdown error", "error", err)
			}
		}
	}

	serverErrCh := make(chan error, 1)
	var masqueGateway *masque.Gateway
	var masqueErrCh chan error
	if cfg.MasqueEnabled {
		serverID, _ := uuid.Parse(cfg.MasqueServerID)
		clusterID, _ := uuid.Parse(cfg.TransportClusterID)
		masqueGateway, err = masque.NewGateway(
			fmt.Sprintf(":%d", cfg.MasquePort), cfg.MasqueTLSCert, cfg.MasqueTLSKey,
			cfg.MasqueURITemplate, cfg.WGPort, transportVerifier, serverID, clusterID, cfg.MasqueMaxClients,
		)
		if err != nil {
			log.Fatalf("failed to initialize MASQUE gateway: %v", err)
		}
		masqueErrCh = make(chan error, 1)
		go func() { masqueErrCh <- masqueGateway.Serve() }()
		slog.Info("MASQUE gateway listening", "port", cfg.MasquePort)
	}
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			serverErrCh <- err
			return
		}
		serverErrCh <- nil
	}()
	if nodeReporter != nil {
		go nodeReporter.Run(shutdownCtx)
	}

	select {
	case err := <-serverErrCh:
		stopManagement()
		if observabilityServer != nil {
			shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			_ = observabilityServer.Shutdown(shutdown)
			cancel()
		}
		if masqueGateway != nil {
			shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			_ = masqueGateway.Shutdown(shutdown)
			cancel()
		}
		if err != nil {
			api.CancelJobs()
			log.Fatalf("server error: %v", err)
		}
	case err := <-masqueErrCh:
		stopManagement()
		api.CancelJobs()
		shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = srv.Shutdown(shutdown)
		if observabilityServer != nil {
			_ = observabilityServer.Shutdown(shutdown)
		}
		cancel()
		if err != nil {
			log.Fatalf("MASQUE server error: %v", err)
		}
	case err := <-observabilityErrCh:
		stopManagement()
		api.CancelJobs()
		shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = srv.Shutdown(shutdown)
		if masqueGateway != nil {
			_ = masqueGateway.Shutdown(shutdown)
		}
		cancel()
		if err != nil {
			log.Fatalf("private observability server error: %v", err)
		}
	case err := <-managementErrCh:
		api.CancelJobs()
		stopManagement()
		shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		if shutdownErr := srv.Shutdown(shutdown); shutdownErr != nil {
			slog.Error("HTTP shutdown after management failure", "error", shutdownErr)
		}
		if observabilityServer != nil {
			if shutdownErr := observabilityServer.Shutdown(shutdown); shutdownErr != nil {
				slog.Error("observability shutdown after management failure", "error", shutdownErr)
			}
		}
		if masqueGateway != nil {
			if shutdownErr := masqueGateway.Shutdown(shutdown); shutdownErr != nil {
				slog.Error("MASQUE shutdown after management failure", "error", shutdownErr)
			}
		}
		cancel()
		if err != nil {
			log.Fatalf("management backend server error: %v", err)
		}
	case <-shutdownCtx.Done():
		slog.Info("shutting down...")

		// Stop periodic jobs before shutting down the HTTP server.
		api.CancelJobs()

		// Give in-flight requests up to 15s to complete.
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			slog.Error("graceful shutdown error", "error", err)
		}
		if masqueGateway != nil {
			if err := masqueGateway.Shutdown(ctx); err != nil {
				slog.Error("MASQUE graceful shutdown error", "error", err)
			}
		}
		if observabilityServer != nil {
			if err := observabilityServer.Shutdown(ctx); err != nil {
				slog.Error("observability graceful shutdown error", "error", err)
			}
		}
		if managementServer != nil {
			if err := managementServer.Shutdown(ctx); err != nil {
				slog.Error("management backend graceful shutdown error", "error", err)
			}
		}

		if err := <-serverErrCh; err != nil {
			slog.Error("server stopped with error", "error", err)
		}
		if observabilityServer != nil {
			if err := <-observabilityErrCh; err != nil {
				slog.Error("observability server stopped with error", "error", err)
			}
		}
		if managementServer != nil {
			if err := <-managementErrCh; err != nil {
				slog.Error("management backend stopped with error", "error", err)
			}
		}
	}

	slog.Info("server stopped")
}
