# SEED DNSSEC lab - tampering demonstration

This directory automates the [SEED Labs DNSSEC lab](https://github.com/seed-labs/seed-labs/tree/master/category-network/DNSSEC)
and runs the *tamper the zone, watch validation fail* experiment with both `dig` and this
project's validator.

```
 10.9.0.53  local-dns     validating resolver (trust anchor = lab root KSK)
 10.9.0.30  root          "."           signed in Task 3
 10.9.0.60  edu           "edu"         signed in Task 2, publishes DS(example.edu)
 10.9.0.65  example-edu   "example.edu" signed in Task 1, www.example.edu A 1.2.3.5
```

## 1. Start the lab

```bash
git clone https://github.com/seed-labs/seed-labs.git
cd seed-labs/category-network/DNSSEC/Labsetup
docker build -t seed-base-image-bind ./base_image
docker compose up -d
docker ps          # six containers, including the four above
```

Host tools: `sudo apt install -y bind9utils dnsutils` (Debian/Ubuntu) or `brew install bind`.
The lab images are x86-64; on Apple Silicon run the lab in an x86-64 VM or a Linux host.

Install the validator on the host (`pip install -e .` from the repository root), or use
`python3 -m dnssec_validator` - the scripts detect either.

## 2. Build the chain of trust (Tasks 1-4)

```bash
bash seed-lab/setup_tasks_1_to_4.sh
```

For each zone the script generates a ZSK (RSASHA256/1024) and KSK (RSASHA256/2048) with
`dnssec-keygen`, appends the child's `dsset-` DS record to the parent zone, signs with
`dnssec-signzone -S -o <zone>`, copies the `.signed` file into the container and restarts BIND.
Finally the root KSK is installed as `trust-anchors { . initial-key 257 3 8 "..." }` on the
local resolver with `dnssec-validation auto;`. The run ends with

```
dig @10.9.0.53 www.example.edu A +dnssec
;; flags: qr rd ra ad; ...
  OK   AD flag SET - full chain Root -> edu -> example.edu validated by 10.9.0.53
  OK   Root trust anchor file: /home/you/dnssec_keys/root/K.+008+NNNNN.key
```

Keys are kept under `~/dnssec_keys/` (override with `KEYDIR=`); they are ignored by git.

## 3. Run the tampering demo (Q5)

```bash
export SEED_ROOT_KSK=~/dnssec_keys/root/K.+008+NNNNN.key
bash seed-lab/tamper_demo.sh                 # A record 1.2.3.5 -> 9.9.9.9
TAMPER=rrsig bash seed-lab/tamper_demo.sh    # corrupt the RRSIG instead
```

| Part | What happens                                                                                              |
|------|-----------------------------------------------------------------------------------------------------------|
| A    | Baseline: `dig @10.9.0.53 ... +dnssec` shows `ad`; `validate`, `resolve --root-server 10.9.0.30`, `denial` and `lifecycle` all succeed against the lab |
| B    | The signed zone file inside `example-edu` is edited (`sed` for the IP, `awk` for the RRSIG) **without re-signing** and BIND is restarted |
| C    | `dig @10.9.0.65` returns the fake data (NOERROR, no validation); `dig @10.9.0.53` returns **SERVFAIL** with no `ad`; `+cd` shows the bogus data unauthenticated; the custom validator reports **INVALID** at `RRSIG_VERIFICATION` |
| D    | Analysis of the five assignment questions, then the original zone is restored (also on Ctrl-C)             |

The validator commands used by the script, for running by hand:

```bash
# Q1 - DNSKEY from the authoritative server, DS from the parent (edu) server
dnssec-validator validate www.example.edu A --nameserver 10.9.0.65 --ds-nameserver 10.9.0.60

# Q2 - iterative resolution starting at the lab root with the lab trust anchor
dnssec-validator resolve www.example.edu A --root-server 10.9.0.30 --nameserver 10.9.0.53 \
        --trust-anchor-file "$SEED_ROOT_KSK"

# Q3 / Q4
dnssec-validator denial nonexistent.example.edu A --nameserver 10.9.0.65 --ds-nameserver 10.9.0.60
dnssec-validator lifecycle example.edu --nameserver 10.9.0.65 --ds-nameserver 10.9.0.60
```

`--ds-nameserver` exists precisely for this topology: the DS for `example.edu` lives on the
`edu` server, not on `example.edu`'s own server, whereas a public recursive resolver serves both.

## Expected observations (from the original lab run)

* Before tampering: `status: NOERROR`, `flags: qr rd ra ad`, `www.example.edu. IN A 1.2.3.5`
  plus its RRSIG; validator `VALID` with all steps OK.
* After changing the address: the authoritative server happily serves `9.9.9.9` with the *old*
  RRSIG; the validating resolver answers `status: SERVFAIL` and never sets `ad`; the validator
  reports `INVALID`, failure point `RRSIG_VERIFICATION` - DNSKEY retrieval, the DNSKEY
  self-signature and the DS↔KSK match still succeed, isolating the failure to the signature over
  the modified RRset.
* Why: the RRSIG is an RSA-SHA256 signature over the canonical wire form of the A RRset;
  changing the data (or a signature byte) breaks verification, and without the private ZSK no
  valid replacement can be produced.

## Without Docker

The same experiment runs on any machine with `dnssec-validator tamper demo` (in-memory
scenarios) and `dnssec-validator tamper serve` (a local nameserver that serves the spoofed
address with the original RRSIG, for `dig` and for `validate --nameserver 127.0.0.1 --port 5335`).
