# Lab tenant

A stand-in Cortex XSIAM `public_api` you fully control, so the client's
connection path can be exercised — including every way it fails — without a
real tenant, a corporate network, or a credential you are not allowed to break.

```
lab/
├── mock_xsiam.py    # the server: same endpoints, same auth, same error shapes
├── make_certs.sh    # lab CA + server cert, so ca_bundle is testable for real
└── certs/           # generated; gitignored
```

Standard library only. No dependencies, so an LXC container needs nothing but
`python3`.

---

## What it is for

`make test` runs a chain — profile loading, auth header construction, proxy and
TLS settings, error classification — whose *failure* branches are the ones you
meet on a managed laptop at 9am, and the ones you can never practise against a
production tenant. This lets you produce each of them deliberately.

It is a fixture, not a tenant. `/lab/*` control endpoints are unauthenticated
by design, the key lives in plain memory, and there is no authorisation model.
Keep it on your lab network.

---

## Proxmox CT setup

A Debian 12 unprivileged container, 1 core / 512 MB / 4 GB disk is ample.

```bash
# on the Proxmox host
pct create 210 local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst \
  --hostname lab-xsiam --cores 1 --memory 512 --rootfs local-lvm:4 \
  --net0 name=eth0,bridge=vmbr0,ip=dhcp --unprivileged 1 --features nesting=1
pct start 210 && pct enter 210
```

Inside the container:

```bash
apt update && apt install -y python3 openssl git
git clone <this repo> /opt/cortex-xsiam-toolkit
cd /opt/cortex-xsiam-toolkit

./lab/make_certs.sh 192.168.1.210 lab-xsiam.local     # use the CT's own IP
python3 lab/mock_xsiam.py --cert lab/certs/server.pem --key lab/certs/server.key
```

The SAN must carry the exact address the client will connect to. A mismatched
SAN fails identically to an intercepting proxy, which is a confusing first
lesson to teach yourself by accident.

### Run it as a service

```ini
# /etc/systemd/system/lab-xsiam.service
[Unit]
Description=Lab XSIAM tenant
After=network.target

[Service]
WorkingDirectory=/opt/cortex-xsiam-toolkit
ExecStart=/usr/bin/python3 lab/mock_xsiam.py \
  --cert lab/certs/server.pem --key lab/certs/server.key
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
systemctl enable --now lab-xsiam && journalctl -u lab-xsiam -f
```

Watch that journal while you test. It logs an auth verdict per request, which
is where the real diagnosis lives — see [Reading the log](#reading-the-log).

---

## Client side

Copy the CA off the container, then add a profile:

```bash
scp root@192.168.1.210:/opt/cortex-xsiam-toolkit/lab/certs/ca.pem ~/certs/lab-ca.pem
```

```yaml
lab:
  base_url: "https://192.168.1.210:8443"
  api_key: "labkey_example_a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6"
  api_key_id: "42"
  auth_type: "advanced"
  ca_bundle: "/Users/you/certs/lab-ca.pem"
```

That key is the server's built-in default, published on purpose — it
authenticates nothing but this fixture. Override both with `--api-key` and
`--api-key-id` if you would rather not have a real-looking credential in a
config file at all.

```bash
XSOAR_PROFILE=lab make test
```

---

## Rehearsing failures

The server answers correctly until you tell it not to. Flip modes at runtime,
no restart:

```bash
curl -sk -X POST https://192.168.1.210:8443/lab/mode -d '{"mode":"403"}'
XSOAR_PROFILE=lab make test          # now watch the client's 403 branch
curl -sk -X POST https://192.168.1.210:8443/lab/mode -d '{"mode":"ok"}'
```

| Mode | What the client sees | Branch it exercises |
|---|---|---|
| `ok` | 200 with a synthetic alert | success |
| `401` | Cortex's unauthorized envelope | `CortexApiError`, auth |
| `403` | RBAC refusal | `CortexApiError`, permissions |
| `404` | not found | `CortexApiError`, wrong URL path |
| `500` | server error | `CortexApiError`, tenant-side |
| `slow` | 2s delay, then 200 | latency, still succeeds |
| `hang` | 60s delay — outlasts the 30s client timeout | `ConnectTimeout` |

Failures you produce from the client side instead, by editing the profile:

| Change | Expected |
|---|---|
| remove `ca_bundle` | `✗ TLS handshake failed` — the interception rehearsal |
| `insecure: true`, no `ca_bundle` | succeeds, with the warning; proves the escape hatch works |
| flip `auth_type` | 401 — and the server log names it exactly |
| wrong `api_key_id` | 401 — server log says which id it got |
| drop the `-<tenant>` from a real URL | the base_url shape warning |
| point `proxy:` at a dead host | `✗ proxy refused the connection` |

### Clock skew

Advanced auth signs a timestamp, and the server rejects one more than 300s out
(`--max-skew`). A container whose clock has drifted produces a 401 that looks
exactly like a bad key. To see it once, so you recognise it later:

```bash
pct exec 210 -- date -s "+10 minutes"
XSOAR_PROFILE=lab make test          # 401
pct exec 210 -- systemctl restart systemd-timesyncd
```

---

## Reading the log

The client deliberately sees what Cortex would send: a generic 401 envelope
that does not explain itself. The **server log** is where the truth is.

```
→ /public_api/v1/alerts/get_alerts  auth: ✗ auth_type mismatch: the client sent
  standard auth, this tenant expects advanced. Set auth_type: advanced in the
  profile — it must match how the key was created.
```

That asymmetry is the point. Against a real tenant you only ever get the left
half, so knowing what the right half would have said is what makes the 401
diagnosable.

---

## Why the auth check is written out longhand

`mock_xsiam.py` implements the advanced-auth verification from the published
scheme rather than by importing `xsoar_dev.auth`. A mock that authenticates by
calling the very function it exists to test will agree with that function's
bugs. Two independent implementations agreeing is evidence; one implementation
checking itself is not.

[`tests/test_mock_xsiam.py`](../tests/test_mock_xsiam.py) is that comparison,
and it runs in `make check` — so if either side drifts, the suite says so
before the lab does.
