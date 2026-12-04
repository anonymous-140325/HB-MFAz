# HB-MFAz: History-Bound Multi-Factor Authentication and Authorization

Research prototype of HB-MFAz. An IoT node (STM32 NUCLEO-L152RE) authenticates each access request with a key derived from two factors: a
pre-shared key (PSK) provisioned at enrollment, and a key it rebuilds from the start-up pattern of its own SRAM (SRAM PUF + fuzzy extractor).
Neither factor is ever sent. The device first establishes a short-lived session with a two-factor authentication exchange; the session grants
nothing by itself. A verifier accepts a request only if the session is valid and bound to the device, the proof is valid, the nonce is fresh, the
authorization history the request commits to is current, and a grant covers it. The verifier also creates the grants and revocations: it
builds each authorization event, validates it and adds it to the history.

```
 NUCLEO-L152RE                      PC (all on localhost)
+----------------+   USB serial   +-----------+   HTTP    +------------------------+
| firmware       | <------------> | relay     | <-------> | verifier server :8310  |
| PUF+PSK, HKDF, |   115200 8N1   | (carries  |           | checks + history chain |
| Q, HMAC        |                |  messages)| grants, revocations    |
+----------------+                +-----------+           +------------------------+
```

## Layout

| Path | Contents |
|---|---|
| `firmware/src/` | Board firmware in bare-metal C++: `main.cpp` (clock, serial, button, LED), `fh_app.hpp` (boot report, serial protocol, enrollment, session establishment, access request), `fh_device.hpp` (cell capture, key generation and reconstruction, two-factor key schedule with HKDF, request encoding, HMAC) |
| `firmware/build.bat`, `check.ld` | Firmware build; the link fails if static RAM reaches the SRAM region used as the PUF |
| `firmware/host/` | The same application code built for the PC, with a recorded SRAM read in place of the SRAM |
| `lib/pufc/` | Header-only C++ library: SHA-256 / HMAC-SHA256 and BCH(255,k) (no heap, no STL) |
| `fhm/` | Python core: canonical encoding, primitives, request format, history chain, state with compare-and-swap (CAS), verifier, fuzzy extractor, dataset loader |
| `server/` | Verifier server (Flask) with one history chain per device, and its tests |
| `relay/` | Serial-to-HTTP relay, the grant tool, and scripts for repeated timing runs |
| `enrollment/` | Board provisioning (cell list and PSK) |
| `evaluation/` | Key-regeneration accuracy, bit-security estimate, timing tables |
| `reads/board1`, `board2`, `board3` | Raw SRAM start-up reads of the three boards used in our evaluation, 10 each ([details](#published-sram-reads)) |
| `third_party/st/` | STMicroelectronics and Arm files needed by the firmware build ([terms](third_party/st/README.md)) |

These folders are created when you run the code and are listed in `.gitignore`: `dataset/`, `data_cache/`, `boards/`, `build/`, `logs/`, `logs_sim/`.

> `boards/<name>/psk.h` (the pre-shared key) and the built firmware (it contains the PSK) are secrets. Keep them private. No helper data, keys or enrollment records are included in this repository.

## Published SRAM reads

`reads/board1`, `reads/board2` and `reads/board3` hold `read_001.bin` to `read_010.bin` of our three NUCLEO-L152RE boards: the full 80 KB of SRAM after a power cycle, in address order. They were taken with the firmware of the [SRAM Reliability Platform](https://github.com/servinagrero/SRAMPlatform) (the platform behind the public dataset). In these files the chip's unique ID, which that firmware keeps in SRAM, is overwritten with `0` characters. All overwritten bytes lie outside the region used for keys and evaluation (bytes 7168 to 79871), which is unchanged.

**These are test boards only.** The PUF key of a board follows from its start-up pattern, so anyone can derive the PUF keys of these three boards from these files. For these boards the PUF factor is therefore public and only the PSK remains secret.

## External dataset

The cell selection and the accuracy and bit-security evaluation use a public SRAM start-up dataset of 84 boards (9 reads each). It is not included in this repository.

- Dataset: S. Vinagrero et al., "SRAM-Based PUF Readouts", *Scientific Data* 10, 333 (2023)
- Download: [https://doi.org/10.5281/zenodo.7529513](https://doi.org/10.5281/zenodo.7529513) (Zenodo, `crps.csv`)
- Place `crps.csv` in `dataset\` at the repository root, or set `FH_DATASET_DIR` to the folder that holds it. The first run parses it and caches the result in `data_cache\`.

The three test scripts in `server/` do not need it. `enrollment/provision.py` (so every board build) and `evaluation/accuracy.py` and `secret_bits.py` do.

## Requirements

- Windows (the build scripts are `.bat` files). Developed on Windows 11.
- Python 3.11 and the packages in `requirements.txt`.
- The public SRAM dataset (needed to choose the PUF cells and for the evaluation): download `crps.csv` from Zenodo, [doi:10.5281/zenodo.7529513](https://doi.org/10.5281/zenodo.7529513), into `dataset\` (or set `FH_DATASET_DIR` to the folder that holds it). The first use parses it and caches the result in `data_cache\`.
- For the PC build of the board code: MinGW-w64 `g++`.
- For a real board: one or more NUCLEO-L152RE boards, the Arm GNU toolchain `arm-none-eabi-gcc` (tested: GNU Tools for STM32 14.3.rel1 from STM32CubeIDE 2.2; put it on `PATH` or set `ARM_GCC_BIN` to its `bin` folder), STM32CubeProgrammer (`STM32_Programmer_CLI`) and the ST-LINK virtual COM port driver.

All commands below are run in PowerShell from the repository root.

```powershell
python -m venv venv
```
```powershell
.\venv\Scripts\Activate.ps1
```
```powershell
pip install -r requirements.txt
```

## 1. Provision a board

The board is called `myboard` below. (`board1` to `board3` have published reads.)

```powershell
python enrollment\provision.py myboard 2001
```

Arguments: board name, numeric device id, then optionally the number of BCH blocks (5; the firmware is built for 5) and `--new-psk`. It selects 1275 SRAM cells (those whose probability of starting as 1 over the dataset boards is closest to 0.5), draws a random 32-byte `K_PSK` (kept if the board already has one), and writes:

- `boards\myboard\puf_data.h`: cell positions and device id, compiled into the firmware;
- `boards\myboard\psk.h`: the pre-shared key `K_PSK`, compiled into the firmware (secret);
- `boards\myboard\device.json`: board name and device id, used to grant access.

The PUF response, the PUF key, the helper data and `K_auth` are made on the board at enrollment.

## 2. Run without a board (PC build)

The board code runs on the PC with a recorded read in place of the SRAM. Provision one of the boards with published reads, build the PC program, start the verifier server in its own terminal, then enroll, grant and send a session and requests:

```powershell
python enrollment\provision.py board1 2001
```
```powershell
.\firmware\host\build_host.bat board1
```
```powershell
python server\server.py
```
```powershell
python relay\relay.py --exe build\board1\host.exe --sram reads\board1\read_007.bin --keys E --quit
```
```powershell
python relay\register_board.py boards\board1\device.json --grant read:res1
```
```powershell
python relay\relay.py --exe build\board1\host.exe --sram reads\board1\read_003.bin --keys S,A,A --quit
```

Runs with the PC build are logged to `logs_sim\`. Some antivirus or application-control tools block newly built, unsigned executables.

### Server tests

Need neither a board nor the dataset:

```powershell
python server\test_perdevice.py
```
```powershell
python server\test_psk.py
```
```powershell
python server\test_phases.py
```

`test_phases.py` goes through the protocol phase by phase, including session-hijacking cases.

## 3. Run with a board

Build and flash the firmware:

```powershell
.\firmware\build.bat myboard
```
```powershell
STM32_Programmer_CLI -c port=SWD -w build\myboard\fw.bin 0x08000000 -v
```

**Then unplug USB, wait 10 s or more, and plug it in again.** Flashing is a warm reset and SRAM keeps its content across it, so the firmware only recovers a key after a real power-on; otherwise it reports `WARM RESET` and refuses requests.

Start the verifier server (`python server\server.py`), then enroll the board once (serial command `E`; `COM6` is an example). The board runs `Gen` on the start-up pattern captured at this power-up, derives `K_auth`, and sends `K_auth` and the helper data to the verifier through the relay:

```powershell
python relay\relay.py --port COM6 --keys I,E --quit
```

Grant it an operation (grants last 60 minutes by default), then start the relay on the board's COM port:

```powershell
python relay\register_board.py boards\myboard\device.json --grant read:res1
```
```powershell
python relay\relay.py --port COM6
```

| Action | Effect |
|---|---|
| Serial `E` | Enroll: new helper data, registration at the verifier (replaces the previous enrollment) |
| Serial `S`, or long press of B1 while there is no session | Establish a session (two-factor authentication) |
| Short press of B1, or serial `N` | Select the next request (LD2 blinks its number) |
| Serial `1` to `4` | Select `read res1` (default), `read res2`, `write res1`, `write res2` |
| Long press of B1 (about 0.8 s) with a session, or serial `A` | Send the selected request |
| Serial `I` | Repeat the power-up report |
| LD2 on for 2 s / blinking 6 times | Accepted / rejected or error |

Enroll and grant first, then establish the session: a grant, a revocation, an epoch or a policy event ends the device's session, and it expires after 300 s (`FH_SESSION_TTL_S`). A revocation: `register_board.py ... --revoke <grant id or *>`. The serial commands can be sent through the relay, for example `--keys S,3,A`, with `--repeat N` to repeat the sequence. Only one program can hold the COM port. The server keeps everything in memory: after restarting it, enroll and grant again.

## 4. Evaluation

Key-regeneration accuracy: each read in turn enrolls, all other reads try to regenerate the key. It uses the 84 dataset boards plus every board found in `reads\`: with the published reads, 87 boards and 786 reads (6,318 genuine and 610,692 impostor attempts).

```powershell
python evaluation\accuracy.py --full
```

Bit security: sum of the per-cell min-entropy of the selected cells minus the 208 bits per block that the helper data may leak (assumes independent cells). With the published reads this is about 133.4 bits; `--dataset-only` ignores `reads\`.

```powershell
python evaluation\secret_bits.py
```

Timing of enrollment on a board: `Gen` over repeated power-ups (server running), then the table:

```powershell
powershell -ExecutionPolicy Bypass -File relay\run_enroll_timing.ps1 -Port COM6 -Board myboard -Target 20
```
```powershell
python evaluation\enroll_timing_table.py --board myboard --last 20
```

Timing of sessions and requests: each power-up opens one session and sends `-PerPowerUp` requests (server running, board registered and granted; our table: 20 power-ups with 5 requests each). `-SessionPerRequest` opens a new session before every request instead:

```powershell
powershell -ExecutionPolicy Bypass -File relay\run_timing.ps1 -Port COM6 -Board myboard -Target 100 -PerPowerUp 5
```
```powershell
python evaluation\timing_table.py --board myboard --last 100
```

Device times come from the Cortex-M3 cycle counter at 16 MHz. Runs with the PC build are not device timings.

## Protocol as implemented

`Encode` / `enc` is the canonical encoding (type tag, 4-byte length, body; dictionary keys sorted). "domain, then X" is the encoded domain string followed by the bytes of X.

Notation follows the paper: the client `C` is the board (`ID_C`, `id_d` in the code), `V` is the verifier, `pi_C` is the request tag and `pi_A` the session proof. The code differs from the paper's equations in two places:

- `Q` also carries the verifier nonce `n`, as in Algorithm 2 (the paper's Eq. 8 leaves it out).
- `Current` compares the history root `R_j` and the epoch `e_j`; the policy version `v_j` is checked by the compare-and-swap at commit, since the request does not carry `v_j`.

The status of an authorization event is `active` (grant), `revoked`, `epoch`, `policy` or `access` (an accepted request, recorded in Phase IV).

| Phase | Item | Implementation |
|---|---|---|
| I Client enrollment and registration | Fuzzy extractor | `Gen` on the board; code-offset, BCH(255,47), t = 42, 5 blocks; `w` is one power-up read; `K_PUF = SHA-256(w)`; the helper data is registered at the verifier, which sends it with the challenge (Phase II) and the tuple (Phase III) so that the device can run `Rep` |
| I | Randomness of `Gen` | SHA-256 over 4 KB of SRAM start-up noise that nothing has written since power-on (PUF cells cleared), then one hash per block |
| I | Pre-shared key | `K_PSK`: 32 random bytes per device, drawn at provisioning on the PC, stored in the board's flash |
| I | Device key | `K_mix = SHA-256(enc(["HB-MFAz/factor/v1", K_PSK, K_PUF]))`; `PRK = HKDF-Extract("HB-MFAz/salt/v1", K_mix)`; `K_auth = HKDF-Expand(PRK, enc(["HB-MFAz/request-auth/v1", ID_C]), 32)`; the verifier stores `K_auth` only |
| I | Genesis | One chain per device: `R_0 = H("HB-MFAz/genesis/v1", ID_C, e_0)`, `v_0 = 0`; system-wide events are replayed onto a new chain |
| II Session establishment | Exchange | `A = Encode(ID_C, n, ID_V)`; `pi_A = HMAC(K_auth, "HB-MFAz/session/v1", then A)`; its own nonce set |
| II | Session record | `sid` (16 random bytes), `ID_C`, profile, status; lifetime 300 s; one active session per device; writes no history |
| II | End of a session | Superseded by a new one; invalidated by a grant, revocation, epoch or policy event or a re-registration; or expired |
| III Protected authorization request | Tuple | `Q = Encode(ID_C, sid, op, res, ctx, e, n, R_j, ID_V)`; the firmware sends an empty `ctx` |
| III | Proof | `pi_C = HMAC(K_auth, "HB-MFAz/transaction/v1", then Q)` |
| IV Authorization approval and state update | Events | The verifier builds `T_j = (ID_C, ID_G, op, res, scope, policyVersion, e, t_start, t_end, status, ID_V)` and signs it (Ed25519); validation checks `ID_V` and signature, schema, authority over operation and resource (`ADMIN_POLICY` in `fhm/verifier.py`), epoch and policy version |
| IV | History | `R_{j+1} = H("HB-MFAz/history/v1", R_j, Encode(T_j))`, committed by compare-and-swap on `(R_j, e_j, v_j)` |
| IV | Checks | `Wellformed`, `SessionValid`, `Audience`, `Fresh`, `RequestTagValid`, `Current` (root and epoch), `Grant`, `NotRevoked`, `PolicyAllows` (grant matches the current policy version) |
| IV | Nonce | 16 random bytes, bound to device and verifier, valid 30 s, consumed atomically on acceptance |
| IV | Accepted request | Recorded as an `access` event (advances the device's root); then a stand-in protected resource acts |

HTTP endpoints are listed at the top of [`server/server.py`](server/server.py).

### Scope and limitations

- The PSK is stored unencrypted in the board's flash, and flash read-out protection is not enabled: someone with a debugger and the board can read it. The PUF key is never stored.
- Authentication is one-way: the verifier checks that the device holds both factors; the board does not verify the verdict it receives.
- The server's `POST /grant` and `POST /revoke` create grants and revocations. Epoch and policy events are implemented in the verifier (see `server/test_phases.py`), but no endpoint creates them.
- The verifier is trusted for authorization: it decides which events exist and checks them itself. There is no administrator authentication.
- Prototype for localhost: no TLS, so the session reference travels unprotected (a stolen `sid` alone is not enough to be accepted); `/register` (which carries `K_auth`), `/grant` and `/revoke` are unauthenticated. Enrollment assumes a trusted channel.
- Keys and state of the verifier are held in memory only.
- The STM32L152RE has no random number generator. The randomness of `Gen` comes from SRAM start-up noise; in our reads that window differs in about 4 % of its bits between two power-ups. This is not a certified entropy source.
- The cell list is the same for all boards. Key erasure is only attempted in the firmware, not in the Python code.

## Troubleshooting

- `WARM RESET` / `@ERR no-fresh-power-up`: the board was reset without losing power. Unplug, wait 10 s, plug in.
- `NOT ENROLLED`: send `E`.
- `Rep FAILED`: the helper data belongs to another firmware build or cell list, or the read is too noisy; enroll again.
- `no-helper-data` (relay): the verifier has no helper data for this board (server restarted); enroll the board again.
- `Grant` check fails: the grant expired or covers another operation, or the server was restarted.

## Third-party code and data

| Component | Use | Licence |
|---|---|---|
| STM32 startup file, system file, device headers, linker script; Arm CMSIS headers (`third_party/st/`) | Firmware build | See [third_party/st/README.md](third_party/st/README.md) (BSD-3-Clause, Apache-2.0, ST terms in file header) |
| [SRAM Reliability Platform](https://github.com/servinagrero/SRAMPlatform) | Firmware used to collect the published reads (not included) | GPL-2.0 |
| [SRAM PUF dataset](https://doi.org/10.5281/zenodo.7529513) (S. Vinagrero et al., "SRAM-Based PUF Readouts", *Scientific Data* 10, 333, 2023) | Cell selection and evaluation (downloaded by you) | See the Zenodo record |
| Flask, cryptography, NumPy, galois, pySerial | Python dependencies (installed by pip) | BSD-3-Clause; Apache-2.0 or BSD-3-Clause; BSD-3-Clause (and others for bundled parts); MIT; BSD |
