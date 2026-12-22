# certpush

Install TLS certificates on devices that can't run an ACME client themselves: server BMCs, hypervisors and anything you can reach over SSH.

[lego](https://github.com/go-acme/lego) gets the certificate. certpush puts it on the device and then checks that the device serves it. Each device type is a provider, the way each DNS service is a provider in lego.

Why now: Let's Encrypt's default certificates drop to 64 days on February 10, 2027, and every public certificate is capped at 100 days from March 15, 2027 (47 days from 2029). Uploading certificates to BMCs and appliances by hand stops being practical.

Per-device background (which firmware supports what, known traps, sources) lives on [device-cert-renewal.vercel.app](https://device-cert-renewal.vercel.app).

> **Status: early.** The providers follow the vendors' published APIs and are unit-tested against fake servers, but none has been tested on real hardware yet. If you run one of these devices, please try it against a lab unit and open an issue with the result.

## Devices

| Device | Provider | How it works | Status |
|---|---|---|---|
| Dell iDRAC9, iDRAC10 | `idrac` | Device makes the key and CSR (Redfish GenerateCSR), certpush has it signed, then ReplaceCertificate | untested on hardware |
| HPE iLO | `ilo` | Same Redfish CSR flow; firmware support for the standard CertificateService varies | untested on hardware |
| Lenovo XClarity Controller | `xcc` | Same Redfish CSR flow (documented by Lenovo for XCC, XCC2, XCC3) | untested on hardware |
| Supermicro X10/H11 and later | `supermicro` | Same Redfish CSR flow | untested on hardware |
| Any Redfish BMC | `redfish` | DMTF Redfish CertificateService | untested on hardware |
| Proxmox VE | `proxmox` | Uploads cert and key to the node's custom certificate API, restarts pveproxy | untested on hardware |
| Anything with SSH | `ssh` | Writes cert and key to paths you choose, runs your reload command | unit-tested only |

Planned: APC Network Management Card (SSH + .p15), Synology DSM, VMware vCenter, FortiGate, pfSense, OPNsense. Contributions welcome: a provider is one package that implements `certpush.Uploader` or `certpush.CSRDevice`.

## Common questions it answers

- **iDRAC Let's Encrypt / iDRAC certificate renewal:** `certpush run --device idrac` has the iDRAC9 or iDRAC10 make its own CSR, gets it signed through lego (DNS-01) and imports the result. No SCEP or Secure Enterprise Key Manager license needed for a public certificate.
- **iLO Let's Encrypt / iLO certificate renewal automation:** `--device ilo` uses the same Redfish CSR flow. Useful on iLO 7, which dropped automatic certificate enrollment (SCEP).
- **Lenovo XClarity Controller (XCC) SSL certificate automation:** `--device xcc`, Redfish CSR flow for XCC, XCC2 and XCC3.
- **Supermicro IPMI / BMC SSL certificate:** `--device supermicro`, Redfish CSR flow for X10/H11 boards and later.
- **Proxmox ACME certificate with DNS for a node that can't reach the internet, or a cluster:** `--device proxmox` uploads through the API with a token, no root SSH needed. Works as a lego `--renew-hook`.
- **Push a renewed certificate to any Linux box or appliance over SSH:** `--device ssh` with your own cert path and reload command.

Each answer is a lego certificate plus a certpush install, so it renews on whatever schedule you run lego on (a cron job or systemd timer every day is enough for 45 to 64 day certificates).

## Install

```sh
go install github.com/dalali/certpush/cmd/certpush@latest
```

## Use it

### All in one: get a certificate and install it

certpush calls lego for you. DNS-01 validation works for devices that aren't reachable from the internet. DNS credentials use lego's normal variables for your provider (see [lego's DNS providers](https://go-acme.github.io/lego/dns/)).

```sh
export CF_DNS_API_TOKEN=...                       # lego's Cloudflare settings
export CERTPUSH_REDFISH_URL=https://bmc01.example.com
export CERTPUSH_REDFISH_USERNAME=root
export CERTPUSH_REDFISH_PASSWORD=...
export CERTPUSH_REDFISH_INSECURE=true             # first run, while the BMC has its factory certificate

certpush run --device idrac --domains bmc01.example.com \
  --email you@example.com --dns cloudflare --accept-tos --staging
```

Drop `--staging` once it works. `--accept-tos` records that you accept the CA's terms of service. Run it from cron, for example daily; it gets a fresh certificate each time, so schedule it well inside the certificate's lifetime (every 30 days is safe for 45 to 90-day certificates).

For CSR devices (the BMCs), the private key never leaves the device: certpush asks the device for a CSR and has lego sign that CSR.

### As a lego hook

If you already run lego, let it call certpush after each renewal (upload devices only):

```sh
lego --email you@example.com --dns cloudflare -d pve01.example.com \
  renew --renew-hook "certpush install --device proxmox --from-lego-env"
```

### Step by step for CSR devices

```sh
certpush csr --device ilo --cn ilo01.example.com --out ilo01.csr
lego --email you@example.com --dns cloudflare --csr ilo01.csr run
certpush import --device ilo --cert .lego/certificates/ilo01.example.com.crt
```

### Check what a device serves

```sh
certpush verify --addr bmc01.example.com:443
certpush verify --addr bmc01.example.com:443 --cert bmc01.crt --timeout 2m
```

`certpush devices` lists every provider and its settings.

## Settings

| Provider | Variables |
|---|---|
| `redfish`, `idrac`, `ilo`, `xcc`, `supermicro` | `CERTPUSH_REDFISH_URL`, `CERTPUSH_REDFISH_USERNAME`, `CERTPUSH_REDFISH_PASSWORD`, optional `CERTPUSH_REDFISH_INSECURE`, `CERTPUSH_REDFISH_CERT_COLLECTION`, `CERTPUSH_REDFISH_CERT_URI` |
| `proxmox` | `CERTPUSH_PROXMOX_URL` (https://host:8006), `CERTPUSH_PROXMOX_NODE`, `CERTPUSH_PROXMOX_TOKEN_ID` (user@realm!token), `CERTPUSH_PROXMOX_TOKEN_SECRET`, optional `CERTPUSH_PROXMOX_INSECURE` |
| `ssh` | `CERTPUSH_SSH_HOST`, `CERTPUSH_SSH_USER`, `CERTPUSH_SSH_KEY_FILE` or `CERTPUSH_SSH_PASSWORD`, `CERTPUSH_SSH_CERT_PATH`, `CERTPUSH_SSH_KEY_PATH`, optional `CERTPUSH_SSH_RELOAD_CMD`, `CERTPUSH_SSH_KNOWN_HOSTS`, `CERTPUSH_SSH_INSECURE_HOST_KEY`, `CERTPUSH_SSH_HTTPS_ADDR` |

If discovery of the Redfish certificate collection fails on your firmware, set `CERTPUSH_REDFISH_CERT_COLLECTION` (for example `/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates`) and, if needed, `CERTPUSH_REDFISH_CERT_URI`.

Use an account with the least rights that can manage certificates, and keep these variables out of shell history (an env file readable only by the user running certpush works).

## Use it as a library

```go
import (
	"github.com/dalali/certpush"
	"github.com/dalali/certpush/devices/proxmox"
)

dev, _ := proxmox.New(proxmox.Config{BaseURL: "https://pve01:8006", Node: "pve01", TokenID: id, TokenSecret: secret})
_ = dev.Install(ctx, certpush.Certificate{CertPEM: chain, KeyPEM: key})
_ = certpush.Verify(ctx, dev.Address(), "pve01.example.com", chain)
```

`legoflow.Run` does the whole lego + device flow if you want it from Go.

## Writing a provider

Implement one of:

```go
type Uploader interface {
	Device
	Install(ctx context.Context, cert Certificate) error
}

type CSRDevice interface {
	Device
	GenerateCSR(ctx context.Context, req CSRRequest) ([]byte, error)
	ImportSigned(ctx context.Context, cert Certificate) error
}
```

Add it to `devices/devices.go`, read settings from `CERTPUSH_<NAME>_*` variables, and test it against a fake server (see `devices/redfish/redfish_test.go`).

## License

MIT
