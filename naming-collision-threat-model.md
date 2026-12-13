# Naming Collision, Typosquatting, and Dependency Confusion in Inherited Dependency Trees

Addresses [#97](https://github.com/ossf/wg-bear/issues/97).

## 1. Threat Vectors in Multi-Hop Dependency Graphs

In multi-hop dependency graphs, naming risks create distinct supply-chain exposure beyond known advisories or repository health scores:

* **Transitive typosquatting and character confusion:** Near-miss names introduced at hop depth `k >= 2` (adjacent edits, omissions, or separator swaps) inside dependencies not directly reviewed by the consumer.
* **Namespace and scope collisions:** Unscoped or internal naming patterns colliding with public registry entries (such as npm scoped vs. unscoped packages or PyPI separator/case normalization) under ambiguous resolution or private-registry rules.
* **Unpinned transitive ranges:** Floating version constraints (`^`, `~`, `*`, or open bounds) in upstream packages that allow newly published or altered releases to enter resolved graphs after initial review.

## 2. Concrete Multi-Hop Walkthroughs

* **PyPI PEP 503 canonicalization:** Under PEP 503, names differing only by case or runs of `-`, `_`, and `.` normalize to the same canonical form. Treating `foo-bar` and `foo_bar` as separate malicious typosquats creates false positives, whereas a distinct canonical package with a single-character edit or lookalike suffix represents a separate registry identity.
* **Transitive range drift across hops:** An application pinning a direct dependency can still pull a drifting transitive release if an intermediate package specifies a floating range and no lockfile constrains the resolved version.

## 3. Explicit False-Positive Exclusions

* **Standard PEP 503 canonical equivalents:** Pairs that map to the same normalized package name.
* **Legitimate monorepo and split packages:** Co-maintained scoped/unscoped or `-core` / `-cli` / `-types` packages with consistent ownership.
* **Established compatibility shims and major-version lines:** Long-standing versioned or bridge packages with steady maintenance history rather than sudden spikes.

## 4. Triage Model & Escalation Rules

| Dimension | Check | Escalation Rule |
| :--- | :--- | :--- |
| **Canonicalization** | Normalize names per ecosystem rules before similarity checks | Drop purely formatting/case-equivalent matches first |
| **Hop Depth** | Direct (`k = 1`) vs. transitive (`k >= 2`) placement | Flag `k >= 2` candidates for closer review when paired with other signals |
| **Lockfile Pinning** | Exact locked version vs. floating manifest range | Elevate risk when unpinned ranges allow post-review drift |
| **Package Maturity / Signals** | Publication age, adoption consistency, and maintainer history | Prioritize newly created or anomalous lookalikes over established packages |
