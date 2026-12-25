---
title: "Glossary and symbols"
description: "Every term, abbreviation and symbol of these pages."
---

## Terms

| Term | Meaning |
|---|---|
| Abort | A client ends the round: it erases its secrets, uploads nothing and waits for a new round |
| Associated data | Data that an authenticated cipher protects against change but does not encrypt |
| Attacked positions | The parts of the update where the rigged model makes all others contribute zero |
| Bin | A range of the measure $w \cdot x$ in the [same-model attack](/docs/attack/same-model.html) |
| Channel key | The second Diffie-Hellman key of a client, which protects shares on their way |
| Client | A party that holds data and computes an update |
| Cohort | The clients of a run, with their number and the threshold |
| Domain separation | Labels that keep a signature or key for one purpose from being valid for another |
| Evidence record | Two signed statements showing that the server sent different messages in one round |
| Federated learning | [Training one model without collecting the data](/docs/foundations/federated-learning.html) |
| Fingerprint | The SHA-256 hash $h$ of the round message that a client received |
| Fixed-point encoding | [Writing a real number as an integer](/docs/protocol/encoding.html) with a fixed scale |
| Forward secrecy | A long-term key stolen later does not open earlier rounds |
| Gradient | The list of all partial derivatives of the loss |
| Honest | Follows the protocol and does not work with the server |
| Key-list hash | The hash $T$ of the round number and all public values of a round |
| Local steps | Training steps that a client does before it uploads |
| Loss | A number that says how wrong the model is |
| Mask | A random-looking vector added to an update or subtracted from it |
| Model inconsistency | [Different clients receive different models](/docs/foundations/model-inconsistency.html) in one round |
| Nonce | A number used once |
| Roster | The list of the public signing keys of all clients, on each client's own disk |
| Round message | The model and all training settings, in one byte string |
| Salt | Random bytes that make equal inputs give different results |
| Secure aggregation | [A server learns the sum and no single value](/docs/foundations/secure-aggregation.html) |
| Seed (recovery) | 32 random bytes from which a client makes its self mask |
| Self mask | The mask that only one client knows |
| Share | One point of a polynomial that hides a secret |
| Survivors | The clients whose uploads arrived |
| Target | The client that an attack aims at |
| Threshold | The number of shares or signatures that is needed, $t$ |
| Update | The change that a client's data would make to the model |

## Symbols

| Symbol | Meaning |
|---|---|
| $n$ | Number of clients, 3 to 7 |
| $t$ | Threshold of recovery, 3 or 4 |
| $r$ | Round number |
| $D$ | Number of parameters, 25,450 |
| $w$ | All weights of the model (in the same-model attack: one row of $W_1$) |
| $x, y$ | A picture and its label |
| $u_i$ | Update of client $i$ |
| $q_i$ | Its encoded update, integers modulo $2^{32}$ |
| $y_i$ | Its masked upload |
| $m_{ij}$ | Mask of the pair $i, j$ |
| $s_{ij}$ | Diffie-Hellman secret of the pair |
| $k_{ij}$ | Mask key of the pair |
| $h$ | Fingerprint of the round message |
| $T$ | Key-list hash |
| $p, g$ | Prime and generator of the Diffie-Hellman group |
| $q$ | $(p-1)/2$, the order of $g$ and the modulus of secret sharing |
| $F$ | Scale of the encoding, $2^{24}$ |
| $C$ | Clip, 16 |
| $R$ | Modulus of the masks, $2^{32}$ |
| $\eta$ | Learning rate |
| $\Vert$ | Byte strings joined together |
| $\oplus$ | XOR |

## Abbreviations

| Short | Long |
|---|---|
| AES | Advanced Encryption Standard |
| CTR | Counter mode of operation |
| DH | Diffie-Hellman key agreement |
| GCM | Galois/Counter Mode |
| HKDF | HMAC-based Key Derivation Function |
| HMAC | Hash-based Message Authentication Code |
| MAC | Message authentication code |
| NIST | National Institute of Standards and Technology |
| PBKDF2 | Password-Based Key Derivation Function 2 |
| PSS | Probabilistic Signature Scheme |
| ReLU | Rectified Linear Unit |
| RFC | Request for Comments |
| RSA | Rivest-Shamir-Adleman public-key algorithm |
| SHA-256 | Secure Hash Algorithm with a 256-bit output |
| TCP | Transmission Control Protocol |
