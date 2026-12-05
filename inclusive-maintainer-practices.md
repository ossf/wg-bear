<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Inclusive Maintainer Practices: A Practical Guide for Building Welcoming and Sustainable Open-Source Communities

> An adaptable, practical handbook created in support of [OpenSSF BEAR Working Group Issue #8](https://github.com/ossf/wg-bear/issues/8) to help maintainers of OpenSSF Technical Initiatives foster accessible, transparent, and sustainable contributor communities.

**Scope note:** This guide provides adaptable practices rather than a scoring system, ranking, or standalone compliance audit, and it complements existing project policies such as [CONTRIBUTING.md](./CONTRIBUTING.md), the [Code of Conduct](./code-of-conduct.md), the [Technical Charter](./CHARTER.md), and [SECURITY.md](./SECURITY.md). Any future decision to incorporate inclusive contribution guidelines into the OpenSSF project lifecycle process rests with the Technical Advisory Council (TAC) and relevant maintainers.

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Creating Inclusive Contribution Opportunities](#2-creating-inclusive-contribution-opportunities)
3. [Supporting Asynchronous Participation](#3-supporting-asynchronous-participation)
4. [Supporting First-Time Contributors](#4-supporting-first-time-contributors)
5. [Constructive Pull Request Reviews](#5-constructive-pull-request-reviews)
6. [Recognizing Different Types of Contributions](#6-recognizing-different-types-of-contributions)
7. [Contributor Engagement and Retention](#7-contributor-engagement-and-retention)
8. [Practical Maintainer Self-Assessment Checklist](#8-practical-maintainer-self-assessment-checklist)
9. [Reusable Examples and Templates](#9-reusable-examples-and-templates)
10. [Further Resources](#10-further-resources)

---

## 1. Introduction

Inclusive maintainership is the practice of intentionally designing project workflows, communication habits, and review processes so that people with varied backgrounds, skill sets, time zones, and availability can participate meaningfully.

In open-source projects, maintainer behavior directly shapes whether prospective contributors feel able to ask questions, take on tasks, and return after their first contribution. Clear issues, accessible asynchronous decisions, and respectful pull request reviews lower unnecessary friction—not only for newcomers, but also for experienced contributors balancing competing commitments.

These practices matter directly to project sustainability. When participation depends on attending live meetings or knowing unwritten conventions, work concentrates around a small number of active maintainers. When contribution paths are transparent and modular, projects can distribute maintenance load more safely and make steady progress across Technical Initiatives (TIs).

### Who Should Use This Guide

- **Maintainers and Collaborators** of OpenSSF Technical Initiatives looking for practical ways to welcome new contributors and reduce maintainer bottlenecks.
- **Working Group and SIG Leads** seeking shared conventions for asynchronous collaboration, issue triage, and non-code recognition.
- **Reviewers** who want clearer, more consistent ways to give constructive feedback.

### How to Use This Guide

Treat this handbook as an adaptable reference rather than a rigid rulebook. Projects vary in size, maturity, and tooling; adopting even one or two practices—such as improving issue context or summarizing meeting decisions in public threads—can meaningfully improve the contributor experience, while any formal lifecycle adoption remains governed by the OpenSSF TAC and project maintainers.

### How This Guide Differs from Existing Documents

| Resource | Primary audience | Purpose |
|---|---|---|
| Contributor onboarding (for example, [CONTRIBUTING.md](./CONTRIBUTING.md)) | Prospective and new contributors | Explains how to join channels, file issues, and submit pull requests |
| Community conduct policy ([code-of-conduct.md](./code-of-conduct.md)) | All community participants | Establishes standards of acceptable behavior and incident enforcement |
| Governance and security policies ([CHARTER.md](./CHARTER.md), [SECURITY.md](./SECURITY.md)) | Collaborators, leads, and reporters | Defines formal roles, voting, licensing, and vulnerability reporting |
| **Maintainer practices (this guide)** | **Project maintainers and reviewers** | **Provides practical day-to-day habits for scoping work, supporting async contributors, and running constructive reviews** |

---

## 2. Creating Inclusive Contribution Opportunities

Contributors arrive with different levels of technical familiarity, domain knowledge, and available time. Maintainers can broaden participation by structuring work so contributors can identify where help is needed and understand what "done" looks like before they start.

### 2.1 Writing Clear Issues

An issue written solely as a reminder between core maintainers often assumes private context that external contributors do not have. When preparing an issue for community participation, aim to include:

- **Problem statement:** What gap, defect, or need is being addressed?
- **Background and context:** Why does this matter, and where does it fit in the project?
- **Expected outcome:** What should exist or behave differently once the issue is resolved?
- **Scope:** What is included, and what is explicitly out of scope to prevent unplanned expansion?
- **Acceptance criteria:** Specific, verifiable conditions reviewers will check before merging.
- **Relevant references:** Direct links to related files, issues, specifications, or prior discussions.
- **Prerequisites:** Tools, permissions, or background knowledge needed (if any).
- **How to ask questions:** Which thread, channel, or maintainer to contact if something is unclear.

#### Before-and-After Issue Example

**Before (ambiguous and relies on implied context):**

> Title: Setup docs are outdated
>
> The getting started guide doesn't match how tests actually run anymore. Someone should update it.

**After (actionable, scoped, and verifiable):**

> Title: Update required Node.js version in `docs/getting-started.md`
>
> **Problem:** `docs/getting-started.md` still lists Node.js 16 as the minimum version, causing local test commands to fail for new contributors on syntax added for Node.js 20.
>
> **Background:** New contributors follow `docs/getting-started.md` when setting up their local environment for the first time.
>
> **Expected outcome:** The prerequisites section accurately reflects Node.js 20, matching the project's `.github/workflows/ci.yml` configuration.
>
> **Scope:** Update the version requirement and installation note in `docs/getting-started.md` only. Rewriting the full troubleshooting section or modifying CI workflows is out of scope and tracked separately.
>
> **Acceptance criteria:**
> - `docs/getting-started.md` specifies Node.js 20+ as the supported runtime.
> - The example verification command runs cleanly on a fresh Node.js 20 environment.
> - No unrelated formatting or workflow changes are introduced.
>
> **Prerequisites:** Basic familiarity with Markdown and GitHub pull requests; no local build changes required beyond checking the command snippet.
>
> **References:** `docs/getting-started.md` (Prerequisites section) and `.github/workflows/ci.yml` (test matrix).
>
> **Questions:** Comment on this issue or ask in the project chat channel before opening a pull request if any setup step behaves differently on your operating system.

### 2.2 Defining Appropriate Scope

Breaking large initiatives into smaller, independently understandable tasks allows contributors to make meaningful progress in a few hours rather than needing weeks of uninterrupted availability. Small, focused tasks are also easier and faster for maintainers to review.

Consider offering tasks across multiple complexity levels:

| Scope level | Characteristics | Examples |
|---|---|---|
| **Small** | Self-contained, minimal dependencies, clear verification | Fixing a broken reference, adding a missing test case for a documented edge case, clarifying setup instructions |
| **Intermediate** | Touches multiple files or requires modest research/coordination | Writing a how-to guide for an existing workflow, adding input validation with unit tests, reproducing and isolating a reported bug |
| **Advanced** | Involves architectural trade-offs, cross-repository alignment, or security design | Designing a new threat-model section, refactoring a core module interface, drafting an interoperability proposal |

A smaller scope does not mean a smaller contribution to the project's health. Documentation fixes, test coverage, and issue triage are foundational work that keep larger efforts viable.

### 2.3 Identifying Different Contribution Types

Project sustainability depends on far more than feature code. Maintainers can encourage broader participation by explicitly welcoming and labeling non-code work alongside engineering tasks:

- **Software development:** Features, bug fixes, dependency updates, and build automation.
- **Documentation:** Guides, examples, architecture notes, release notes, and link maintenance.
- **Testing:** Unit tests, integration tests, edge-case coverage, and manual verification.
- **Research:** Comparative analysis, standards mapping, and ecosystem surveys.
- **Accessibility improvements:** Heading hierarchy checks, descriptive link text, plain-language edits, and keyboard or screen-reader usability fixes.
- **Issue triage:** Categorizing incoming reports, checking for duplicates, and requesting missing details.
- **Reproduction of bugs:** Creating minimal reproducible examples and confirming affected environments.
- **Community support:** Answering newcomer questions in forums, issues, or chat channels.
- **Outreach and educational material:** Workshop guides, starter tutorials, summaries, and community presentations.

### 2.4 Maintaining Good First Issues

Simply applying a `good first issue` label to a backlog item is not enough. Unmaintained or overly complex issues carrying that label can discourage newcomers on their very first interaction with the project.

To keep beginner-friendly issues genuinely approachable:

1. **Verify suitability:** Confirm the change does not depend on undocumented architecture, private credentials, or unresolved design debates.
2. **Provide full context:** Link directly to the affected files, relevant tests, and style or contribution rules.
3. **State prerequisites honestly:** If a task requires Docker, a specific language runtime, or domain familiarity, say so upfront.
4. **Avoid hidden dependencies:** Do not tag work that requires informal coordination outside public channels unless that path is clearly explained.
5. **Keep status and labels current:** Remove the `good first issue` label if scope expands, if a pull request is already in review, or if the issue becomes stale.
6. **Provide a point of contact:** Note how contributors can ask clarifying questions or request feedback on an approach before investing significant time.

---

## 3. Supporting Asynchronous Participation

OpenSSF communities span global time zones, work schedules, and caregiving or academic commitments. Requiring synchronous attendance at live meetings to understand project direction or influence decisions excludes capable contributors.

### 3.1 Meeting Accessibility

When a project holds synchronous meetings or working calls, simple habits make those meetings accessible to participants who cannot attend live:

- **Publish agendas in advance:** Share proposed topics at least a few days ahead in a public issue, doc, or mailing list so absent contributors can leave written input beforehand.
- **Provide clear meeting details:** Include date, UTC time alongside local time conversions, calendar link, and joining instructions.
- **Share notes promptly:** Post readable notes in a repository file or public document linked from the meeting issue or README.
- **Record decisions and context:** Capture *what* was decided and *why*, not just raw conversational transcripts.
- **Document action items:** List concrete next steps and link them to tracked issues where work will happen.
- **Share recordings when appropriate:** Publish recordings when permitted by participants and OpenSSF/Linux Foundation policies, and pair them with written summaries so contributors do not have to watch an entire video to catch up.

### 3.2 Asynchronous Discussions

Keep substantive technical and community conversations in durable, searchable channels:

- **GitHub issues:** Best for scoped work items, bug reports, and proposal feedback.
- **Pull request discussions:** Best for line-level implementation, test, and wording review.
- **Mailing lists:** Best for formal announcements, broad notices, and cross-group coordination.
- **Community chat:** Useful for quick questions and informal coordination; summarize any resulting decisions back into the relevant GitHub issue or mailing list.
- **Discussion threads (such as GitHub Discussions):** Useful for open-ended design exploration before creating concrete issues.

Avoid finalizing project direction solely in private direct messages or undocumented side calls. If a quick synchronous conversation resolves a blocker, post a brief summary in the public issue so others can follow and weigh in.

### 3.3 Decision Transparency

When documenting a decision reached in a meeting or thread, record enough context for someone reading weeks later to understand it:

- **Decision:** Clear statement of what was agreed.
- **Context:** The problem, constraint, or user need that prompted the decision.
- **Alternatives considered:** Options discussed and why they were not selected at this time.
- **Action items and owners:** Specific tasks created and who volunteered to move each forward (if assigned).
- **Follow-up requirements:** Open questions, review windows, or conditions for revisiting the decision.

### 3.4 Response Expectations

Contributors benefit from knowing when they are likely to hear back, while maintainers need boundaries that prevent burnout. Communicate realistic expectations rather than promising immediate turnaround:

- State typical review or triage timeframes in `CONTRIBUTING.md` or issue templates (for example, "Maintainers aim to acknowledge new pull requests within a few business days, though complex reviews may take longer").
- Mention known quiet periods (major conferences, holidays, or release freezes).
- Encourage contributors to leave a polite follow-up comment if an issue or pull request has had no response past the stated timeframe.

#### Example: Asynchronous Contribution Proposal

```markdown
### Proposal: Add automated Markdown link checking to pull requests

- **Problem:** Broken relative links in documentation are currently caught only during manual review.
- **Proposed approach:** Add a lightweight GitHub Actions workflow running on documentation pull requests to check internal file links, configured as informational first before considering whether to make it required.
- **Expected outcome:** Contributors receive immediate automated feedback on broken internal links without waiting for a maintainer review.
- **Feedback requested:** Are maintainers comfortable adding a new workflow file, and should external URLs be excluded to avoid transient network failures?
- **Feedback window:** Open for async comments until Friday next week before opening a draft PR.
```

---

## 4. Supporting First-Time Contributors

A contributor's first interaction often determines whether they remain involved in a project. Maintainers do not need to solve tasks for newcomers, but clear orientation removes avoidable confusion.

### 4.1 Welcoming Contributions

- **Acknowledge the contribution:** Thank the contributor for taking the time to file an issue, ask a question, or open a pull request.
- **Respond constructively to questions:** Treat honest questions as signals that project documentation may need clarification, rather than as interruptions.
- **Explain project context:** Briefly share why a rule, check, or design choice exists instead of citing it without explanation.
- **Share useful references:** Link directly to the relevant section of `CONTRIBUTING.md`, style guides, or existing examples in the repository.
- **Demystify repository workflows:** When a project configures automated checks—such as a Developer Certificate of Origin (DCO) `Signed-off-by` trailer—clarify when the requirement applies and share safe steps to fix a failing check rather than leaving it unexplained. Note that requirements vary by project and contribution type: for example, the WG-BEAR [Technical Charter](./CHARTER.md) requires DCO sign-off for new inbound code contributions while specifying CC BY 4.0 for documentation, even though some repositories enable automated DCO checks across all pull requests.

### 4.2 Providing Guidance

Contributors come from varied backgrounds—students, security practitioners, technical writers, or engineers new to a given stack. Avoid assuming every newcomer knows the same local tooling or project shorthand:

- Point to a brief overview of repository layout or project architecture when a change spans multiple files.
- State contribution and testing expectations clearly (for example, which local command runs tests or linters).
- Explain how the review process works (whether one or two maintainer approvals are needed, and whether CI checks must pass before review).
- Define project-specific acronyms on first mention in issues and reviews.

### 4.3 Communicating Next Steps

Ambiguity after a review is one of the most common reasons first-time pull requests stall. Make the path forward explicit:

- **What has been accepted:** Confirm which parts of the contribution already look good.
- **What needs revision:** List the specific changes needed before the PR can be merged.
- **What is optional:** Note nice-to-have improvements or follow-up ideas clearly so the contributor does not feel pressured to expand scope indefinitely.
- **What happens after merge:** Let the contributor know if the change will appear in an upcoming release, doc site build, or working group update.
- **Where to go next:** Suggest a related issue or area if the contributor expresses interest in continuing.

#### Examples of Effective Maintainer Responses

- **Guiding a newcomer through a failed DCO check (when enabled by the repository):**
  > "Thanks for opening your first pull request here! The content changes look clear. Notice that this repository's DCO check requires a `Signed-off-by` line in each commit message (applicable where the project requires DCO sign-off—for instance, under the WG-BEAR charter for inbound code contributions, or across all PRs if the repo's CI enforces it globally). Because amending rewrites commit history, first check which commit or commits are missing the required sign-off. If only the latest commit on your own feature branch is affected, and nobody else is basing work on it, you can add the sign-off using `git commit --amend -s --no-edit` and update the remote branch using `git push --force-with-lease`. If multiple commits are affected, follow the repository's documented remediation process or ask a maintainer before rewriting history. Amending the latest commit alone does not add sign-offs to earlier commits. Let me know if you prefer another option or hit any snags."
- **Keeping scope manageable during review:**
  > "Thank you for putting this guide together. The structure and examples address the issue well. Before merging, could we fix the two broken anchor links noted inline? I also left one optional wording suggestion—feel free to take it or leave it, or we can address broader restructuring in a separate issue."
- **Closing the loop after merge:**
  > "Merged—thank you for updating the prerequisites and verifying the setup command! If you are interested in a follow-up task, Issue #XX covers checking whether the contributor FAQ needs the same runtime note."

---

## 5. Constructive Pull Request Reviews

Code and documentation reviews are collaborative conversations, not tests of compliance. Practical, respectful reviews improve quality while keeping contributors motivated.

### 5.1 Actionable Feedback

Review comments are easiest to act on when each comment:

1. **Identifies the concern:** Points to the exact line, file, or behavior in question.
2. **Explains why it matters:** Connects the feedback to correctness, security, clarity, accessibility, or user impact.
3. **Suggests a concrete improvement:** Offers a clear direction or example rather than leaving the author guessing.
4. **References project conventions:** Links to documented standards where applicable instead of relying on unwritten preferences.
5. **States whether it is blocking:** Makes clear whether a change is required before merge.

### 5.2 Required Versus Optional Changes

Using plain-text labels in review comments helps authors prioritize updates and avoids relying on color or tone alone:

- **`[Required]` (Blocking):** Must be addressed before merge (for example, incorrect behavior, security risk, broken links, missing applicable license/DCO requirements, or failing tests).
- **`[Recommended]` (Non-blocking or discussion):** Meaningful improvement to clarity, maintainability, or edge-case handling; worth discussing or addressing if straightforward.
- **`[Optional]` (Nit / Suggestion):** Minor phrasing or stylistic preference that the author is welcome to skip without delaying merge.
- **`[Question]`:** A request to understand the author's reasoning before deciding whether any change is needed.

### 5.3 Respectful Review Communication

Focus feedback on the artifact (the code, test, documentation, or design) rather than the contributor.

| Area | Unhelpful feedback | Improved alternative |
|---|---|---|
| **Code** | "This is wrong. Fix it." | "`[Required]` This parser assumes a non-empty list and raises an index error on `[]`. Could you add a guard for the empty-input case and a unit test covering it?" |
| **Documentation** | "This section is confusing and way too wordy." | "`[Recommended]` Readers new to OpenSSF may not recognize the acronym `TI` here. Could we spell out 'Technical Initiative (TI)' on first use and split the third paragraph into a short bulleted list for readability?" |
| **Testing** | "No tests? Not merging this." | "`[Required]` Thanks for fixing the timeout bug. To prevent regressions, could you add a test verifying that the retry loop exits after the configured limit? Happy to point you to an existing test in `tests/` as a starting pattern." |
| **Design discussion** | "Why would you do it this way? We never do that." | "`[Question]` Introducing a new configuration file here adds another setup step for small projects. Have you considered reading this option from the existing environment config instead, or is there a constraint that requires a separate file?" |

### 5.4 Transparent Review Decisions

Clear communication around review outcomes builds trust even when a change cannot be accepted as written:

- **Approval:** State clearly what looks ready and whether another reviewer's approval or CI pass is still needed before merge.
- **Requested changes:** Summarize the key blocking items in the main review comment so the author does not have to hunt across dozens of inline notes.
- **Rejection with reasons:** If a pull request falls outside project scope or conflicts with project architecture/policy, explain *why* respectfully, acknowledge the effort invested, and mention alternative repositories or approaches if known.
- **Review delays:** If a PR waits longer than usual, post a brief note acknowledging the delay and giving an honest estimate of when reviewers expect to take a look.
- **Conflicting feedback:** When two maintainers give contradictory suggestions, maintainers should align directly in the thread and state a clear single path forward so the contributor is not caught in the middle.

> **Governance note:** These review communication practices complement—and never override—repository-specific branch protection rules, maintainer approval thresholds, or OpenSSF Technical Charter requirements.

---

## 6. Recognizing Different Types of Contributions

Measuring project participation strictly by lines of code or merged pull requests overlooks essential work that keeps open-source communities healthy, secure, and usable.

Maintainers can intentionally recognize non-code contributions across areas such as:

- **Documentation improvements:** Clarifying setup guides, updating outdated instructions, and structuring reference materials.
- **Testing and quality assurance:** Expanding test coverage, validating release candidates, and verifying fixes across environments.
- **Research and technical analysis:** Evaluating security standards, comparing tooling options, and synthesizing community feedback.
- **Bug reports and reproduction steps:** Filing thorough issue reports with minimal reproduction cases that save maintainers hours of debugging.
- **Accessibility improvements:** Improving screen-reader navigation, heading structure, plain language, and alternative text.
- **Community moderation and support:** Welcoming newcomers in Slack or issues, answering recurring questions, and upholding the Code of Conduct.
- **Mentoring:** Guiding newcomers or mentees through their first issues, reviews, and community calls.
- **Outreach and educational resources:** Writing recaps, organizing office hours, giving talks, and creating learning materials.

### Practical Ways to Acknowledge Contributions

- Mention contributors (with their consent where appropriate) in release notes, meeting minutes, and Working Group updates.
- Leave specific, genuine thank-you notes on issues when someone provides clear reproduction steps or helpful triage context.
- Invite active non-code contributors—such as regular triagers, writers, or community facilitators—to participate in roadmap planning or become Collaborators under the repository's [Technical Charter](./CHARTER.md) process.
- Avoid introducing artificial contribution leaderboards, automated point systems, or commit-count rankings, which can incentivize low-value churn and undervalue thoughtful review, mentoring, and research.

---

## 7. Contributor Engagement and Retention

Healthy contributor retention grows out of predictable, respectful collaboration—not mandatory participation quotas or pressure to stay constantly active. Many open-source contributors participate between jobs, coursework, or personal commitments, stepping back and returning as life permits.

Maintainers can support sustainable engagement by:

- **Acknowledging effort early:** Even a brief "Thank you, I will review this later this week" shows a contributor their work did not vanish into a void.
- **Communicating review delays proactively:** Let contributors know when capacity is tight rather than leaving PRs silent for weeks.
- **Following up on unanswered questions:** Periodically check open issues or discussions where a contributor asked a question that went unanswered.
- **Keeping decisions visible:** Ensure contributors returning after a break can quickly catch up through public notes, roadmaps, and issue updates.
- **Offering suitable follow-up tasks:** When a contributor finishes a task and asks what to work on next, point them to one or two well-scoped issues aligned with their interests.
- **Avoiding unnecessary pressure:** Respect when contributors pause work or hand off an issue; thank them for what they completed and reopen the task cleanly for others if needed.
- **Encouraging peer collaboration:** Connect contributors working on related areas so knowledge is shared rather than bottlenecked through one maintainer.

---

## 8. Practical Maintainer Self-Assessment Checklist

This checklist is intended for periodic self-reflection by maintainers and project teams. It carries no scores, maturity levels, rankings, or standalone certifications; any future lifecycle requirements remain a separate decision for the OpenSSF TAC and relevant maintainers.

### Contribution Opportunities

- [ ] Are issues understandable without private or meeting-only context?
- [ ] Are expected outcomes and acceptance criteria clear?
- [ ] Are tasks available at different levels of complexity?
- [ ] Are first-time contribution opportunities genuinely approachable and kept up to date?

### Asynchronous Participation

- [ ] Are meeting agendas shared in advance?
- [ ] Are notes and decisions documented in accessible public spaces?
- [ ] Can contributors participate meaningfully without attending live meetings?
- [ ] Are important project decisions visible and explained?

### Contributor Support

- [ ] Are first-time contributors acknowledged promptly and respectfully?
- [ ] Are questions answered constructively and without jargon barriers?
- [ ] Are tooling, testing, and workflow expectations communicated clearly?
- [ ] Are next steps explained clearly after reviews or merges?

### Pull Request Reviews

- [ ] Is review feedback specific and actionable?
- [ ] Are blocking changes clearly distinguished from optional suggestions?
- [ ] Are review decisions (including rejections or scope limits) explained clearly?
- [ ] Are review delays communicated openly?

### Recognition and Engagement

- [ ] Are non-code contributions (docs, triage, accessibility, testing, mentoring) acknowledged?
- [ ] Are contributors kept informed about progress on their issues and PRs?
- [ ] Are opportunities for continued participation visible and easy to find?
- [ ] Is participation encouraged without unrealistic availability expectations or pressure?

---

## 9. Reusable Examples and Templates

The templates below are ready to copy and adapt to any repository's workflows. They use plain Markdown structure and text labels so they remain clear across terminals, GitHub UI, and assistive technologies.

### 9.1 Beginner-Friendly Issue Template

```markdown
## Title
<!-- Concise, descriptive issue title summarizing the task. -->

## Problem
<!-- What gap, bug, or documentation need does this issue address? -->

## Background
<!-- Relevant context so someone new to the repository understands why this matters. -->

## Expected Outcome
<!-- What will exist or work differently once this issue is resolved? -->

## Scope
- **In scope:** <!-- Specific files, components, or tasks included. -->
- **Out of scope:** <!-- Related work intentionally deferred to separate issues. -->

## Acceptance Criteria
- [ ] <!-- Specific, verifiable check 1 -->
- [ ] <!-- Specific, verifiable check 2 -->
- [ ] <!-- Documentation or tests updated, if applicable -->

## Prerequisites
<!-- Tools, permissions, or background knowledge required (or state "None beyond basic Git/Markdown"). -->

## References
- <!-- Link to relevant file, line range, or prior discussion -->

## How to Ask Questions
Comment directly on this issue or ask in `<project-chat-channel>` before starting if any requirement is unclear.
```

### 9.2 Asynchronous Contribution Proposal Template

```markdown
## Proposal Title
<!-- Clear, specific title describing the proposed change. -->

## Problem or Opportunity
<!-- What issue, recurring friction, or improvement motivates this proposal? -->

## Proposed Approach
<!-- Concrete description of what you plan to change or introduce. -->

## Expected Outcome
<!-- How maintainers, contributors, or users will benefit if adopted. -->

## Relevant Discussion Links
- <!-- Related issues, PRs, meeting notes, or mailing-list threads -->

## Feedback Requested
<!-- Specific questions you want maintainers or community members to weigh in on. -->

## Next Steps
- **Feedback window:** <!-- Suggested date for async input before implementation begins -->
- **Proposed follow-up:** <!-- Draft PR, follow-up issue, or agenda item -->
```

### 9.3 Constructive Pull Request Review Examples

These examples illustrate practical ways to phrase common review comments; they are optional references rather than rigid scripts.

- **Requesting a code change:**
  > "`[Required]` In `parse_config()`, missing environment variables currently return `None`, which triggers an unhandled `AttributeError` on line 42. Could you add an explicit fallback or raise a clear configuration error message when the variable is unset?"
- **Requesting documentation clarification:**
  > "`[Recommended]` The installation section mentions running the verification script, but does not note whether Python 3.10+ is required. Adding the minimum supported version and an example command would help newcomers avoid setup errors."
- **Asking for additional tests:**
  > "`[Required]` The fix for relative path normalization looks good. Could you add a unit test covering Windows-style backslashes (`\`) so this behavior stays protected against regressions?"
- **Explaining a blocking issue:**
  > "`[Required]` Thanks for proposing this workflow update. Right now it grants `contents: write` permission across the whole job, which exceeds our repository's least-privilege workflow guidelines. Before we can merge, could you restrict `permissions` to `contents: read` at the workflow level?"
- **Providing an optional suggestion:**
  > "`[Optional]` Consider extracting these three repeated URL checks into a small loop for readability. Totally fine to merge as-is if you prefer to keep the diff minimal."

---

## 10. Further Resources

- [OpenSSF BEAR Working Group README](https://github.com/ossf/wg-bear)
- [OpenSSF BEAR Working Group Contributing Guide](https://github.com/ossf/wg-bear/blob/main/CONTRIBUTING.md)
- [OpenSSF BEAR Working Group Code of Conduct](https://github.com/ossf/wg-bear/blob/main/code-of-conduct.md)
- [OpenSSF BEAR Working Group Technical Charter](https://github.com/ossf/wg-bear/blob/main/CHARTER.md)
- [OpenSSF BEAR Working Group Roadmap](https://github.com/ossf/wg-bear/blob/main/Roadmap.md)
- [Issue #8: Establish inclusive contribution guidelines for OpenSSF projects](https://github.com/ossf/wg-bear/issues/8)
- [OpenSSF TAC Project Lifecycle Process](https://github.com/ossf/tac/blob/main/process/project-lifecycle.md)
- [Open Source Security Foundation (OpenSSF)](https://openssf.org/)
