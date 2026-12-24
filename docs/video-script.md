# LatticeDroid — PQC Assessment & Migration: Video Shot-List / Script

**Premise (one line):** Everyone says "start your post-quantum migration." Nobody
shows you how to find what to migrate. Let's do it, live, on a realistic app.

**Length:** ~13-15 min · **Audience:** security architects, engineers, people who
know "PQC" is coming but don't know where to start · **Tone:** calm, honest, no
hype. Views my own. No client names. Standards stated directionally.

**The spine:** Inventory → classify → prioritise → migrate the asymmetric layer →
leave the symmetric layer alone. The payoff is the dashboard flipping from red
"Not PQC-ready" to green "Application PQC-ready" with one click.

---

## Pre-flight checklist (do this BEFORE recording)

- [ ] Stack up and healthy: `docker compose up -d` (with `. .\set-crdp-certs.ps1` if using CRDP), confirm the health dot is green.
- [ ] **Reset to a clean "before" state in one command:** `.\demo-reset.ps1` (sets classical mode + clears data). Dashboard should then read **Not PQC-ready**, 0 customers. Re-run this between takes.
- [ ] Two windows arranged: **browser** on `https://localhost:3000` and a **terminal**.
- [ ] Browser cert warning pre-cleared (install `root-ca.pem` once, or accept the warning off-camera).
- [ ] **SECRETS OFF SCREEN — non-negotiable.** Never show: `.env`, the CRDP registration token, the PowerShell `Get-Content` of any key, or `cat` of a `*-key.pem` / `*.seed`. Keep the compose file scrolled away from the token lines if you open it.
- [ ] Have these two terminal commands ready to paste:
  - `openssl s_client -connect localhost:8080 </dev/null 2>/dev/null | grep "Negotiated TLS1.3 group"`
  - `curl -sk https://localhost:3000/api/v1/debug/raw/<id> | jq` (optional; the UI shows this too)

---

## ACT 1 — The question (~2 min)

**Shot 1 — Cold open (talking head or slide)**
- **Screen:** Title card: *"Is your app post-quantum ready? Let's actually check."*
- **Say:** "You've heard it: start migrating to post-quantum cryptography. But before you migrate anything, you have to answer a harder question. What in your application is even at risk? Today I'm going to take a realistic app, inventory its cryptography, rate every piece for quantum risk, and then migrate it, live. No slides of theory. A real running system."

**Shot 2 — 30-second concept primer (simple diagram)**
- **Screen:** Two columns: "Symmetric (AES, SHA) → safe" and "Asymmetric (RSA, ECDH, signatures) → at risk."
- **Say:** "One idea makes all of this tractable. A quantum computer treats two kinds of cryptography completely differently. Symmetric crypto, like AES, is only slightly weakened. Grover's algorithm nibbles at it; AES-256 stays safe. Asymmetric crypto, RSA and elliptic curve, is broken outright by Shor's algorithm. So a post-quantum migration is not 'replace all your crypto.' It's: find the asymmetric parts, and replace those. Everything else, you leave alone. That makes it a bounded problem."

---

## ACT 2 — The app, and 'is there even crypto here?' (~2 min)

**Shot 3 — Meet the app**
- **Screen:** Browser, the LatticeDroid console (logo, dark/B&W). Click to the **Customers** page.
- **Say:** "This is LatticeDroid. It's deliberately ordinary: a customer service with personal data and payment details. It encrypts sensitive fields, it talks to a key manager over mutual TLS, it has a PKI. It looks like a hundred real apps you run."
- **Do:** Create a customer (name, email, DOB, phone, address). It appears in the list.

**Shot 4 — Encryption at rest is real (money shot #1)**
- **Screen:** Click **"At rest"** on the customer row. The ciphertext-vs-plaintext split appears (black "stored in Postgres" panel vs white "decrypted in app").
- **Say:** "Here's what's actually stored in the database: ciphertext. The app only decrypts it in memory, on read. So there IS real cryptography here protecting this data. The question is: which of it survives a quantum computer, and which doesn't?"

---

## ACT 3 — ASSESS (~4 min, the heart)

**Shot 5 — Open the assessment**
- **Screen:** Click to the **Assessment** page. Verdict banner: ✕ **Not PQC-ready**, tiles show 2 safe / 5 vulnerable.
- **Say:** "This is a live cryptography bill of materials, a CBOM, for the running service. Every cryptographic operation the app uses, rated. And the verdict right now: not post-quantum ready. Let's walk it, because every row teaches something."

**Shot 6 — The SAFE rows (what you don't migrate)**
- **Screen:** Point at **Field encryption (AES / CRDP)** and **Hashing (SHA-256)**, both SAFE. Click the green **SAFE** badge to reveal the legend.
- **Say:** "Field encryption, the customer data at rest, is AES, handled by the key manager. Hashing is SHA-256. Both are symmetric-strength, both are safe. This is the good news nobody leads with: the biggest, scariest-sounding part, your encrypted data, mostly doesn't need to change. You do not migrate this."

**Shot 7 — The VULNERABLE rows (the actual work)**
- **Screen:** Point at **TLS key exchange**, **Integrity signatures (Ed25519)**, and the three **PKI certificate** rows, all VULNERABLE. Click a red **VULNERABLE** badge to reveal the Shor legend.
- **Say:** "Now the at-risk list. The TLS key exchange, the signatures on our audit records, and the certificates, all asymmetric, all broken by Shor. Notice something: the app read its own certificates and flagged them. It's honest about itself."

**Shot 7b — Show the actual code (click the badge)**
- **Screen:** On **Integrity signatures** (or **TLS key exchange**), the clicked badge now reveals a **Before / After code diff** (classical panel on the left, inverted post-quantum panel on the right). It's still showing "Before" since we're classical, but both halves are visible.
- **Say:** "And this is the part I like: the app shows you the real code. Here's the classical signing call today, Ed25519. And here's what it becomes, ML-DSA, straight from the Go standard library. The whole migration for this seam is that one call. Keep that in mind, because in a minute we're going to flip it."
- *(Note: the code diff appears on the three migratable seams — TLS key exchange, integrity signatures, and, in `local` field mode, the KEK key-wrap.)*

**Shot 8 — The reframe**
- **Screen:** Hold on the summary: 2 safe, 5 vulnerable.
- **Say:** "So the hard part of a post-quantum migration was never the mathematics. It's this inventory. Knowing what you have. Most real apps have their crypto scattered everywhere, and the first job is simply finding it. Once you can see it, the migration is bounded: it's this short list of asymmetric things."

---

## ACT 4 — MIGRATE (~4 min, the payoff)

**Shot 9 — Prioritise, then flip**
- **Screen:** The **Migration** toggle [ Classical | Post-quantum ].
- **Say:** "What do we fix first? Confidentiality in transit, because of harvest-now-decrypt-later: an attacker records your traffic today and decrypts it years later once they have a quantum computer. That's the key exchange. So we migrate that first. In this app, the whole migration is behind one switch, because the crypto was built to be swappable. That's the real lesson: crypto-agility is an architectural property."
- **Do:** Click **Post-quantum**.

**Shot 10 — The flip (money shot #2 — this is your thumbnail)**
- **Screen:** The dashboard reloads: verdict → ✓ **Application PQC-ready**, vulnerable tile drops 5 → 3, the TLS / key-wrap / signatures rows turn green.
- **Say:** "One click. The key exchange is now hybrid X25519 plus ML-KEM-768. The signatures are now ML-DSA. And look what we did NOT touch: AES and hashing stayed exactly where they were. The migration was bounded to the asymmetric layer, exactly as predicted."

**Shot 10b — The code is now the 'After' (click a green badge)**
- **Screen:** Click the now-green **Integrity signatures** badge again. The same Before/After diff is there, but point out that the running code is now the right-hand ("After") version.
- **Say:** "Same code panel as before, except this is live now. The signer the running app is using is the post-quantum one on the right. We didn't fake the dashboard; the backend actually swapped the implementation behind the interface. That's crypto-agility: the change is a configuration flip, not a rewrite."

**Shot 11 — Prove it on the wire (money shot #3)**
- **Screen:** Terminal. Run:
  `openssl s_client -connect localhost:8080 </dev/null 2>/dev/null | grep "Negotiated TLS1.3 group"`
  → `Negotiated TLS1.3 group: X25519MLKEM768`
- **Say:** "This isn't a label on a dashboard. This is the actual TLS handshake. The negotiated group is X25519 combined with ML-KEM-768. Classical key exchange and post-quantum key exchange, run together, and you have to break both. That is post-quantum cryptography, live, in the standard library."
- **(Optional)** Toggle back to **Classical**, re-run, show `X25519`. Then back to PQC.

---

## ACT 5 — The honest ending: the slow half (~1.5 min)

**Shot 12 — Why it's not fully green**
- **Screen:** Point at the three **PKI certificate** rows, still VULNERABLE, and read the verdict line: *"Application cryptography is PQC-ready. The only remaining items are PKI certificates, pending CA support for ML-DSA."*
- **Say:** "Notice it says Application PQC-ready, not fully ready. The certificates are still RSA, and that's deliberate and honest. Here's the key distinction people miss: the certificate and the key exchange are different jobs. The key exchange creates the session secret, that's confidentiality, and we migrated it. The certificate only signs the handshake to prove identity, that's authentication. You cannot harvest a signature and forge it later, so it's lower urgency. And you can't migrate it yet anyway, because certificate authorities don't issue ML-DSA certificates at scale. This is the slow half of the migration, and it's blocked on the ecosystem, not on you."

---

## ACT 6 — Takeaways & CTA (~1.5 min)

**Shot 13 — The method generalises**
- **Screen:** Simple recap slide: Inventory → Classify → Prioritise by data lifetime → Migrate asymmetric → Leave symmetric → Track the blocked (PKI).
- **Say:** "That's the whole method, and it works on any app. Inventory your crypto. Classify it, symmetric safe, asymmetric at risk. Prioritise by data lifetime, transit first. Migrate the asymmetric layer, prefer hybrid. Leave the symmetric layer alone. And track the parts blocked on vendors, like PKI. One more honest note: this app reports on itself because I instrumented it. For an app you don't control, you'd scan it instead. Same bill of materials, different trust model."

**Shot 14 — Outro**
- **Screen:** End card with links.
- **Say:** "If you want the thinking behind each step, the articles are linked below: what actually breaks, building a CBOM, where post-quantum lands first, migrating signatures. Thanks for watching. Views are my own."

---

## On-screen text / lower-thirds (suggestions)
- Act 1: "Grover nibbles. Shor demolishes."
- Act 3: "The hard part isn't the math. It's the inventory."
- Act 4: "Crypto-agility = migrate with a config change, not a rewrite."
- Act 5: "Key exchange = confidentiality. Certificate = authentication."
- Act 5: "PKI is the slow half, blocked on the ecosystem."

## Article cross-links to put in the description
- what-quantum-actually-breaks · building-a-cbom-you-can-act-on · where-post-quantum-lands-first · migrating-signatures-the-slow-half · ranking-pqc-migration-by-data-lifetime · the-post-quantum-algorithms

## Safety reminders (repeat to yourself before export)
- No `.env`, no registration token, no private keys / seeds on screen, ever.
- Demo data only. No real customer data, no client names.
- "Views my own." Standards (CNSA 2.0, CA timelines) stated directionally.
