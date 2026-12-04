# ezserver

This is an easy-to-use wrapper around Go's HTTP and HTTPS servers.

# Demonstrations

Checkout the [demo](demo) folder for some samples.

# Automatic HTTPS

ACME certificates are obtained and renewed by
[CertMagic](https://github.com/caddyserver/certmagic), using ECDSA P-384
certificate keys. This version requires Go 1.26 or newer.

Set `TLSConfig.ACMEHosts` to the allowed domain names. Certificates are obtained
on demand during TLS handshakes. `ACMEDirectoryURL` selects the ACME directory
(Let's Encrypt production by default). Continue forwarding HTTP challenge
requests through `HTTPS.HandleAutocertRequest`; TLS-ALPN challenges are also
supported. The existing `Default`, `Named`, and `RootCAs` fields are unchanged.

`ACMECacheDir` may point to an existing autocert cache directory. New data is
stored under `<ACMECacheDir>/ezserver-certmagic/`; legacy files are neither read
nor modified or deleted. The first handshake for each domain therefore obtains
a new certificate, subject to the CA's issuance limits. With an empty
`ACMECacheDir`, certificates and accounts are kept only in memory.

`TLSConfig.ToConfig` now returns an `*ezserver.ACMEManager` as its second value,
instead of an `*autocert.Manager`. Direct callers must call its `Stop` method
when finished to stop certificate maintenance. `HTTPS` handles this cleanup
automatically on stop and reconfiguration.

# License

**ezserver** is licensed under the BSD 2-clause license. See [LICENSE](LICENSE).

```
Copyright (c) 2014-2015, Alex Nichol.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer. 
2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
