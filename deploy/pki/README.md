# Management PKI and interoperability

[Management sidecars](MANAGEMENT_SIDECARS.md) describes the verified
host-to-host transport. [Host-local mTLS](LOCAL_MANAGEMENT.md) describes
the separate local trust chain. Endpoint keys stay on the owning host;
only public CSRs and issued certificates are transferred.

To run the disposable interoperability lab, use Python 3 and OpenSSL
3.5 or later and choose a new directory outside this repository:

```sh
python3 deploy/pki/pq_lab.py /tmp/midorivpn-pq-lab
```

Lab trust roots and keys are for testing only. The inter-host templates use
the documentation address `192.0.2.20`; use your test destination and
matching certificate SAN instead, and restrict the listener to the test
source and destination before enabling it.
