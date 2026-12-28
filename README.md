# openshift-5-ledger

Public append-only ledger of OpenShift 5 releases: Red Hat signing keys and signatures, image digests, and channel upgrade graph, with provenance for every record.

This is **not** code, configuration or an image mirror. It is data: JSON files written once and never modified. The git history is the audit trail.

## What it records

| Directory | One file per | Contents |
|---|---|---|
| `keys/<hex>.json` | **signing key** used by Red Hat (K1, K2, GPG *release key 2*) | fingerprint, public key, where Red Hat publishes it, where it was first seen, which roles were observed |
| `releases/<version>/<arch>.json` | **release × architecture** (e.g. `5.0.6/x86_64.json`) | release image digest and config, the key its `ClusterImagePolicy` requires, the complete list of images it is made of (with each component's source repository and commit), upgrade metadata |
| `signatures/<hex>.json` | **signature** (cosign or GPG *atomic*) | what is signed, with which key, where it lives, transparency log receipt, first verification result |
| `artifacts/<hex>.json` | **raw artifact**: the signature material exactly as Red Hat served it, byte for byte | lets anyone re-verify offline, even if the source stops serving it |
| `cycles/YYYY/MM/DD/<HHMMSS>.json` | **observer run** | what was queried (with the hash of each response), what was added, counters, alerts, and the hash of the previous cycle |
| `schema/*.schema.json` | the format of each of the above (JSON Schema 2020-12) | executable documentation |

File names are the lowercase hexadecimal part of the record's `id` or `fingerprint`. Records are immutable: a new fact is a new file. The only dated records are the cycles, which are chained to each other by hash.

## Where the data comes from

| Data | Source | Documented by |
|---|---|---|
| Release image per architecture, digests, versions | `quay.io/openshift-release-dev/ocp-release` (registry v2) and `api.openshift.com/api/upgrades_info/v1/graph` (Cincinnati) | docs.okd.io *Using Sigstore*; developers.redhat.com *Upgrades Information Service* |
| cosign signatures | tag `sha256-<digest>.sig` in the same repository | docs.okd.io *Using Sigstore* |
| Key **K1** (the one clusters require) | inside every release: `release-manifests/0000_90_openshift-cluster-image-policy.yaml` | docs.okd.io *Using Sigstore* |
| Key **K2** | the Rekor bundle embedded in each cosign signature | not published by Red Hat |
| GPG *atomic* signature | `mirror.openshift.com/pub/openshift-v4/signatures/openshift-release-dev/ocp-release/sha256=<digest>/signature-1` | docs.okd.io *Verifying image signatures* |
| Key **GPG release key 2** | `access.redhat.com/security/data/fd431d51.txt` | access.redhat.com *Product Signing Keys* |
| Channel list | `github.com/openshift/cincinnati-graph-data/channels/` | cincinnati-graph-data |

## How tampering is prevented

- **Append-only.** Nothing is edited or deleted. Results that change over time (whether a signature still verifies) are recorded as new facts, never overwritten.
- **Protected `main`**: no force pushes, no deletions.
- **Data records are written by a GitHub App**, not by a person.
- **Content-addressed**: record names are the SHA-256 of their content; artifacts carry the hash of the original bytes, so a modified file is detectable without any external reference.
- **Chained cycles**: every run records the hash of the previous one, so a removed or rewritten cycle breaks the chain.
- Red Hat changes things too (signature back-fills, retractions, duplicated layers). This ledger exists so that *what was there* stays provable.

## How to verify it yourself

Validate every record against its schema (`pip install jsonschema` first):

```bash
python3 - <<'EOF'
import glob, json
from jsonschema import Draft202012Validator
kinds = {"keys": "key", "releases": "release", "signatures": "signature", "artifacts": "artifact", "cycles": "cycle"}
bad = 0
for d, name in kinds.items():
    v = Draft202012Validator(json.load(open(f"schema/{name}.schema.json")))
    for p in glob.glob(f"{d}/**/*.json", recursive=True):
        bad += bool(list(v.iter_errors(json.load(open(p)))))
print("invalid records:", bad)
EOF
```

Re-verify a cosign signature with only what the ledger holds (key and release digest):

```bash
digest=$(python3 -c "import json; print(json.load(open('releases/5.0.6/x86_64.json'))['release_image']['digest'])")
python3 -c "import json; print(json.load(open('keys/ba9d26350d78893a20f337e2153a113108bfcf064085afaee60d446e63405576.json'))['public_key'], end='')" > k1.pub
cosign verify --key k1.pub --rekor-threshold=0 quay.io/openshift-release-dev/ocp-release@$digest
```

Re-verify the GPG signature from the stored artifact, without touching Red Hat's servers:

```bash
python3 -c "import json,base64; a=json.load(open('$(python3 -c "import json,glob; print([p for p in glob.glob('signatures/*.json') if json.load(open(p))['kind']=='gpg-atomic' and json.load(open(p))['subject']['version']=='5.0.6' and json.load(open(p))['subject']['arch']=='x86_64'][0])")['source']['artifact']['path']")); open('signature-1','wb').write(base64.b64decode(a['bytes_base64']))"
python3 -c "import json; print(json.load(open('keys/567e347ad0044ade55ba8a5f199e2f91fd431d51.json'))['public_key'], end='')" > release-key-2.asc
gpg --import release-key-2.asc && gpg --decrypt signature-1      # "Good signature from Red Hat, Inc. (release key 2)"
```

Check the cycle chain (each `previous.sha256` equals the SHA-256 of the previous cycle file):

```bash
python3 - <<'EOF'
import glob, hashlib, json
cycles = sorted(glob.glob("cycles/*/*/*/*.json"))
for prev, cur in zip(cycles, cycles[1:]):
    ok = json.load(open(cur))["previous"]["sha256"] == hashlib.sha256(open(prev, "rb").read()).hexdigest()
    print(cur, "chain ok" if ok else "CHAIN BROKEN")
EOF
```

## How it is generated

[openshift-5-ledger-observer](https://github.com/danifernandezs/openshift-5-ledger-observer) runs as a stateless container: it resolves the channels to observe against the official channel list, records every release of those channels for the signed architectures together with their signatures and raw artifacts, writes the cycle record and pushes through the App. A run that finds nothing new still commits its cycle: proof that it ran and of what it saw. The channels observed and the schedule live in the observer's configuration, not here.

## License

This work is licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/).

Please read the [LICENSE](LICENSE.txt) file for more details.
