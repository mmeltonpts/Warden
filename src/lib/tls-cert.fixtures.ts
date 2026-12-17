/**
 * Throwaway certificates for tls-cert.test.ts: example.org names and a documentation address
 * (192.0.2.10) only. Public certificates, no keys — every private key a test needs is generated at
 * run time with node:crypto, so none is stored in this public repository. Made with OpenSSL:
 *
 *   SELF_SIGNED  CN=console.example.org, SAN DNS:console.example.org + IP:192.0.2.10, EC P-256,
 *                2026-01-01 → 2035-12-30 (3,650 days, like the installer's), CA:TRUE, no EKU.
 *   TEST_CA      O=Example Org, CN=Example Test Root CA, self-signed, 2026-01-01 → 2036-01-01.
 *   CA_LEAF      CN=warden.example.org, issued by TEST_CA, SAN DNS:warden.example.org +
 *                DNS:console.example.org, EKU serverAuth, CA:FALSE, 2026-01-01 → 2027-02-02 (397 days).
 *   SELF_SIGNED_LEAF  CN=console.example.org, SAN DNS:console.example.org, EC P-256, self-signed but NOT
 *                a CA: basicConstraints critical CA:FALSE, keyUsage critical digitalSignature +
 *                keyEncipherment (no keyCertSign, so OpenSSL's checkIssued(itself) is false), EKU
 *                serverAuth, 2026-01-01 → 2027-02-02 (397 days) — the shape the runbook's recipe makes.
 */

export const SELF_SIGNED = `-----BEGIN CERTIFICATE-----
MIIBtzCCAV2gAwIBAgIUKss/F9wFIekFeJGkiN28fNRg7RgwCgYIKoZIzj0EAwIw
HjEcMBoGA1UEAwwTY29uc29sZS5leGFtcGxlLm9yZzAeFw0yNjAxMDEwMDAwMDBa
Fw0zNTEyMzAwMDAwMDBaMB4xHDAaBgNVBAMME2NvbnNvbGUuZXhhbXBsZS5vcmcw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATCBs+wZRyRTbZvggOnKMRg0K4i3T2x
s1iP929YORab5qGJmtUxfut+nyiwzl2qGg9tFiGw4/3U+vJt7BrC0Ho6o3kwdzAd
BgNVHQ4EFgQUfZQoDXvE0qrXVIeHUApbOKWO9RswHwYDVR0jBBgwFoAUfZQoDXvE
0qrXVIeHUApbOKWO9RswDwYDVR0TAQH/BAUwAwEB/zAkBgNVHREEHTAbghNjb25z
b2xlLmV4YW1wbGUub3JnhwTAAAIKMAoGCCqGSM49BAMCA0gAMEUCICTMgArSehn2
RC2AlmrTa8QKn9yLEi2dxZ1P/7kH+xrJAiEA6MLjbKo1Hms7sjjEVtY+HgeaeeS/
oYV14E1vxIZML5g=
-----END CERTIFICATE-----
`;

export const SELF_SIGNED_SHA256 =
  '6F:AF:50:54:65:B9:5A:19:27:54:83:21:C7:3F:62:B3:49:C8:17:2D:42:F9:E2:FD:6B:58:75:3F:F4:E5:8B:D3';
export const SELF_SIGNED_SHA1 = '94:DE:6A:F0:52:FF:51:B6:85:60:55:29:2D:4B:FF:88:AD:DB:2E:69';

export const TEST_CA = `-----BEGIN CERTIFICATE-----
MIIBwDCCAWWgAwIBAgIUcrv9W7tMI8jtNAfevzB87/hD2L4wCgYIKoZIzj0EAwIw
NTEUMBIGA1UECgwLRXhhbXBsZSBPcmcxHTAbBgNVBAMMFEV4YW1wbGUgVGVzdCBS
b290IENBMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowNTEUMBIGA1UE
CgwLRXhhbXBsZSBPcmcxHTAbBgNVBAMMFEV4YW1wbGUgVGVzdCBSb290IENBMFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7VtvQJWwkCBwoRJg5smek4/jstOw/MNt
AdVKBTbozOVfhaf6pH3jBqceigXwHw5riVMhbIjLvQ9bMVGREQ5OUaNTMFEwHQYD
VR0OBBYEFPtgPgESI76yxyPd1CA5rSLP/LJ3MB8GA1UdIwQYMBaAFPtgPgESI76y
xyPd1CA5rSLP/LJ3MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAwRgIh
AKGFp65QUWVo56Qk36chDZZZWbKNWVtj8JuAL/C6eowoAiEAp5R+/ofeaqgXbooV
21459dBt35TYzMea0DXNbZS+x5k=
-----END CERTIFICATE-----
`;

export const CA_LEAF = `-----BEGIN CERTIFICATE-----
MIIB2jCCAYCgAwIBAgICEAAwCgYIKoZIzj0EAwIwNTEUMBIGA1UECgwLRXhhbXBs
ZSBPcmcxHTAbBgNVBAMMFEV4YW1wbGUgVGVzdCBSb290IENBMB4XDTI2MDEwMTAw
MDAwMFoXDTI3MDIwMjAwMDAwMFowHTEbMBkGA1UEAwwSd2FyZGVuLmV4YW1wbGUu
b3JnMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtwbMck6sIVIc29FmWgOELIUe
kSskX0/IpZGF2NeirxtBQRYDROX97o/C7tcodWHTVfAi+RI9oK8fVrzp66zCFaOB
lzCBlDAyBgNVHREEKzApghJ3YXJkZW4uZXhhbXBsZS5vcmeCE2NvbnNvbGUuZXhh
bXBsZS5vcmcwEwYDVR0lBAwwCgYIKwYBBQUHAwEwCQYDVR0TBAIwADAdBgNVHQ4E
FgQUC8HEZbFKl90SkvgirszZrhhrQzowHwYDVR0jBBgwFoAU+2A+ARIjvrLHI93U
IDmtIs/8sncwCgYIKoZIzj0EAwIDSAAwRQIhAI3bur58xI/lsqsGjMbVHxodnQIr
tBxxdHZ1hBQK1aXQAiAi6UVuwOM0GZPqAAHPjhRPulN1dEjG27cgjJyI0np2Og==
-----END CERTIFICATE-----
`;

export const CA_LEAF_SHA256 =
  '08:21:22:41:98:7D:F3:2D:7C:8B:3C:E3:20:47:DB:DD:8F:AC:92:C3:4B:16:E5:C0:F4:7E:1B:EF:18:CB:AC:08';

export const SELF_SIGNED_LEAF = `-----BEGIN CERTIFICATE-----
MIIB1TCCAXugAwIBAgIUTqsXvyVQHW0vuW5P79FOeybtogswCgYIKoZIzj0EAwIw
HjEcMBoGA1UEAwwTY29uc29sZS5leGFtcGxlLm9yZzAeFw0yNjAxMDEwMDAwMDBa
Fw0yNzAyMDIwMDAwMDBaMB4xHDAaBgNVBAMME2NvbnNvbGUuZXhhbXBsZS5vcmcw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASvgJXF0FRl9bBuhb7h+XNZviQD/nv6
5wlR79uk1pm6wgOqxKLjmLYgsWxF1xUxGFh+jfb40rJCpmMYX7VEa2NMo4GWMIGT
MB0GA1UdDgQWBBSjjGikmdht1pAFwAxqOFpXWMVeHzAfBgNVHSMEGDAWgBSjjGik
mdht1pAFwAxqOFpXWMVeHzAeBgNVHREEFzAVghNjb25zb2xlLmV4YW1wbGUub3Jn
MAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgWgMBMGA1UdJQQMMAoGCCsGAQUF
BwMBMAoGCCqGSM49BAMCA0gAMEUCIQDziI3ZMYr80+llBxrkLzd3r3CctwtiOvff
PpKfiVsUcQIgDb0LOxQNGZ+4ndhFsiyCIj0pl4v+06//g7CvcnoXWDo=
-----END CERTIFICATE-----
`;

export const SELF_SIGNED_LEAF_SHA256 =
  '72:3C:33:29:9D:20:A4:5A:E8:0F:AB:C3:F2:59:8E:4B:2E:E5:69:22:23:6C:3C:A3:2B:25:46:9F:78:46:E1:B9';
