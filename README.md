# VoxSign

Prototype for securing voice messages. Each message is signed on the sender's device, and the recipient also sees two risk scores: does the voice match the sender's voiceprint, and does it look like a deepfake?

Built as a term project for the Cryptography course at Dokuz Eylül University (2026).

## How it works

1. The browser records the message (Opus) and signs it with an **Ed25519** key that stays in the browser. The signature covers the audio, sender, recipient, chat, time and sequence number.
2. The server compares the voice with the sender's **protected voiceprint**: a 192-dimensional ECAPA-TDNN embedding, projected with a per-user key and reduced to 192 bits. A leaked template can be replaced by issuing a new key.
3. The pretrained **AASIST** model gives a deepfake risk score.
4. The recipient sees one label:

| Label | Meaning |
|---|---|
| Safe | Signature checks pass, both risks are below their thresholds |
| Suspicious | One risk is above its threshold |
| Dangerous | Both risks are above their thresholds |
| Rejected | Signature, freshness, sequence, recipient or chat check failed |

The demo includes an attacker console for replay, tampering, a stolen device key with a cloned voice, key replacement and a new fake account.

## Results

Evaluated on 9,468 audio files from ASVspoof 2019 LA and In-the-Wild, each under three conditions. Values are equal error rates (lower is better).

| Condition | Deepfake detector, ASVspoof | Deepfake detector, In-the-Wild | Voiceprint, unprotected | Voiceprint, protected |
|---|---|---|---|---|
| Uncompressed | 1.0% | 42.9% | 0.7% | 1.9% |
| Opus 24 kbit/s | 2.3% | 43.6% | 0.9% | 2.4% |
| Opus 8 kbit/s | 6.7% | 47.9% | 4.3% | 7.6% |

![Equal error rates by condition](results/figs/fig_eer_conditions.png)

More tables are in `results/`. The scripts that produced them are not part of this repository.

### Limitations

- The detector is close to chance level on In-the-Wild recordings, so it does not generalize to unseen real-world deepfakes.
- Protecting the voiceprint costs some accuracy, and strong compression (8 kbit/s) raises all error rates.
- If a user's projection key leaks together with the template, the protection no longer holds.
- This is a local, single-machine prototype, not a messaging product.

## Run

Requires Python 3.10 and `ffmpeg` with libopus.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python demo/server.py                  # real models; ECAPA-TDNN is downloaded on first start
python demo/server.py --stub-models    # UI only, fixed fake scores
```

Open http://127.0.0.1:8000. The server listens on the local machine only.

Accounts and messages are stored in `~/voxsign_data/demo` (change with `VOXSIGN_DEMO_DIR`). With the real models, processed messages are also saved as WAV files in `results/demo_tests/`, which git ignores.

## Tests

```bash
python -m pytest demo/tests -q
```

Tests that need speech files use the In-the-Wild dataset in `~/voxsign_data/release_in_the_wild` and are skipped if it is missing. The browser and server encoding check needs Node.js.

## Layout

| Path | Content |
|---|---|
| `demo/server.py` | FastAPI application |
| `demo/protocol.py`, `demo/static/js/protocol.js` | Signed message format, same bytes in Python and JavaScript |
| `demo/receiver.py` | Recipient checks and label decision |
| `demo/kms.py`, `demo/template_db.py` | Projection keys and protected templates, stored separately |
| `voxsign_models.py` | Wrappers for AASIST and ECAPA-TDNN |

## Third-party code

`third_party/aasist` contains the AASIST model and weights by NAVER Corp. (MIT, see its `LICENSE` and `NOTICE`), from https://github.com/clovaai/aasist. ECAPA-TDNN comes from SpeechBrain.
