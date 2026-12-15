<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Inclusive Maintainer Practices: A Practical Guide for Building Welcoming and Sustainable Open-Source Communities

> An adaptable, practical guide created in support of [OpenSSF BEAR Working Group Issue #8](https://github.com/ossf/wg-bear/issues/8) to help maintainers of OpenSSF Technical Initiatives (TIs) lower barriers to participation, support asynchronous contributors, and make project outputs easier to adopt.

---

## Executive Summary

- **What this guide is:** A practical, adaptable reference of day-to-day maintainer habits, shared label conventions, and reusable Markdown snippets for welcoming and retaining contributors.
- **Who should use it:** Maintainers, Collaborators, Working Group and Special Interest Group (SIG) leads, and pull request reviewers across OpenSSF Technical Initiatives.
- **Problems it addresses:** High barriers for newcomers navigating multiple Technical Initiatives and meetings; limited time or capacity for small, asynchronous contributions; and technical outputs that are hard for adopters to consume incrementally.
- **How to use it:** Treat this guide as a modular menu rather than an all-or-nothing rulebook. Adopting even one practice—such as scoping smaller tasks, adding a standard "How to Contribute" section, or clarifying review labels—meaningfully lowers contributor friction.
- **Scope and governance:** This guide carries no scoring, ranking, maturity model, or standalone certification. It complements existing project governance and contribution policies (such as repository `CONTRIBUTING.md`, Code of Conduct, `SECURITY.md`, and Technical Charter files) rather than replacing them. Any future decision to incorporate inclusive contribution guidelines into the formal OpenSSF project lifecycle process rests with the Technical Advisory Council (TAC) and relevant maintainers.

---

## Table of Contents

- [Executive Summary](#executive-summary)
- [1. Introduction](#1-introduction)
- [2. Creating Inclusive Contribution Opportunities](#2-creating-inclusive-contribution-opportunities)
  - [2.1 Writing Clear Issues](#21-writing-clear-issues)
  - [2.2 Defining Appropriate Scope](#22-defining-appropriate-scope)
  - [2.3 Suggested Contribution Labels and Task Types](#23-suggested-contribution-labels-and-task-types)
  - [2.4 Maintaining Beginner-Friendly Issues](#24-maintaining-beginner-friendly-issues)
  - [2.5 Helping Newcomers Choose a Technical Initiative and Initial Task](#25-helping-newcomers-choose-a-technical-initiative-and-initial-task)
  - [2.6 Making Technical Initiative Outputs Easier to Adopt Incrementally](#26-making-technical-initiative-outputs-easier-to-adopt-incrementally)
- [3. Supporting Asynchronous Participation](#3-supporting-asynchronous-participation)
  - [3.1 Meeting Accessibility](#31-meeting-accessibility)
  - [3.2 Asynchronous Discussions](#32-asynchronous-discussions)
  - [3.3 Decision Transparency](#33-decision-transparency)
  - [3.4 Response Expectations](#34-response-expectations)
- [4. Supporting First-Time Contributors](#4-supporting-first-time-contributors)
  - [4.1 Welcoming Contributions and Workflow Context](#41-welcoming-contributions-and-workflow-context)
  - [4.2 Providing Guidance](#42-providing-guidance)
  - [4.3 Communicating Next Steps](#43-communicating-next-steps)
  - [4.4 Communicating Clearly Across Languages and Backgrounds](#44-communicating-clearly-across-languages-and-backgrounds)
- [5. Constructive Pull Request Reviews](#5-constructive-pull-request-reviews)
  - [5.1 Actionable Feedback](#51-actionable-feedback)
  - [5.2 Required Versus Optional Changes](#52-required-versus-optional-changes)
  - [5.3 Respectful Review Communication](#53-respectful-review-communication)
  - [5.4 Transparent Review Decisions](#54-transparent-review-decisions)
- [6. Recognizing Contributions](#6-recognizing-contributions)
- [7. Contributor Engagement and Retention](#7-contributor-engagement-and-retention)
- [8. Practical Maintainer Self-Assessment Checklist](#8-practical-maintainer-self-assessment-checklist)
- [9. Reusable Markdown Snippets and Examples](#9-reusable-markdown-snippets-and-examples)
  - [9.1 Adaptable Issue-Body Snippet](#91-adaptable-issue-body-snippet)
  - [9.2 Standard README "How to Contribute" Snippet](#92-standard-readme-how-to-contribute-snippet)
  - [9.3 Asynchronous Contribution Proposal Snippet](#93-asynchronous-contribution-proposal-snippet)
  - [9.4 Constructive Pull Request Review Examples](#94-constructive-pull-request-review-examples)
- [10. Further Resources](#10-further-resources)

---

## 1. Introduction

Inclusive maintainership is the practice of intentionally designing project workflows, communication habits, and review processes so people with varied backgrounds, skills, time zones, and schedules can participate meaningfully.

Maintainer habits directly shape whether contributors understand how to get started, feel comfortable asking questions, and return after a first interaction. When participation depends on attending live meetings or knowing unwritten conventions, work concentrates around a small set of regular participants. When issues, asynchronous decisions, and Technical Initiative (TI) outputs are modular and transparent, projects can distribute maintenance more sustainably.

### How This Guide Complements Existing Documentation

Using the OpenSSF BEAR Working Group's documentation as an example, maintainer practices sit alongside—without overriding—contributor onboarding and formal governance documents:

| Resource | Primary audience | Purpose |
|---|---|---|
| Contributor onboarding (for example, [WG-BEAR CONTRIBUTING.md](https://github.com/ossf/wg-bear/blob/main/CONTRIBUTING.md)) | Prospective and new contributors | Explains how to join channels, file issues, and submit pull requests |
| Community conduct policy (for example, [WG-BEAR Code of Conduct](https://github.com/ossf/wg-bear/blob/main/code-of-conduct.md)) | All community participants | Establishes standards of acceptable behavior and enforcement |
| Governance and security policies (for example, [WG-BEAR Technical Charter](https://github.com/ossf/wg-bear/blob/main/CHARTER.md), [WG-BEAR SECURITY.md](https://github.com/ossf/wg-bear/blob/main/SECURITY.md)) | Collaborators, leads, and reporters | Defines formal roles, voting, licensing, DCO obligations, and vulnerability reporting |
| **Maintainer practices (this guide)** | **Project maintainers and reviewers** | **Offers practical day-to-day habits for scoping work, labeling tasks, supporting async contributors, and running constructive reviews** |

---

## 2. Creating Inclusive Contribution Opportunities

Contributors bring diverse technical backgrounds and time budgets. Clear issue framing, shared labels, and modular scoping help contributors identify where help is needed and see what "done" looks like before writing a line of code or prose.

### 2.1 Writing Clear Issues

An issue written as shorthand between core maintainers often assumes private context that newcomers cannot see. When opening an issue for community participation, include:

- **Problem statement:** What gap, defect, or need is being addressed?
- **Background and context:** Why does this matter, and where does it fit in the project?
- **Expected outcome:** What should exist or behave differently once resolved?
- **Scope:** What is included, and what is explicitly out of scope?
- **Acceptance criteria:** Specific, verifiable checks reviewers will verify before merging.
- **Relevant references:** Direct links to affected files, tests, or prior discussions.
- **Prerequisites:** Required tools, permissions, or domain knowledge (if any).
- **How to ask questions:** Which issue thread, chat channel, or maintainer to contact before starting.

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

Breaking large initiatives into smaller, independently verifiable tasks lets contributors make real progress in a single sitting—or even a 20-minute window—rather than needing weeks of continuous availability. Small tasks also reduce review bottlenecks.

Offer tasks across multiple complexity levels:

| Scope level | Characteristics | Examples |
|---|---|---|
| **Small** | Self-contained, minimal setup, clear verification, easy async handoff | Fixing a broken link, verifying a quickstart step and posting the exact error output, adding one missing edge-case test |
| **Intermediate** | Touches multiple files or requires modest research/coordination | Writing a how-to guide for an existing workflow, adding input validation with unit tests, isolating a reported bug |
| **Advanced** | Involves architectural trade-offs, cross-repository alignment, or security design | Authoring a threat-model section, refactoring a core module interface, drafting an interoperability proposal |

Small-scoped tasks also allow partial asynchronous handoffs: if a contributor runs out of time after testing a setup step or narrowing down a bug, posting what they tried and observed in the issue lets the next contributor pick up directly from that comment.

### 2.3 Suggested Contribution Labels and Task Types

Repositories use different tooling and label sets, so the table below is a **suggested convention** rather than an official OpenSSF-wide mandate. Maintainers can adopt this shared set as-is or map it onto their existing labels so newcomers see consistent signals across both code and non-code work:

| Suggested label | Purpose | When maintainers should apply it | Practical example |
|---|---|---|---|
| `good first issue` | Signals a well-scoped task suitable for a first-time contributor | Task has clear files/links, explicit acceptance criteria, no hidden dependencies, and up-to-date context | `good first issue`: Update outdated CLI flag example in `README.md` with exact reproduction steps |
| `help wanted` | Highlights active project needs open to community contributors | Task is approved in direction and ready for external pickup (small, intermediate, or advanced) | `help wanted` + `testing`: Add regression tests for empty-config handling in `config_loader.py` |
| `documentation` | Surfaces writing, editing, clarifying, and link-maintenance tasks | Guides, tutorials, release notes, glossary definitions, architecture notes, or broken-link fixes | `documentation` + `good first issue`: Clarify Linux prerequisite packages in setup instructions |
| `testing` | Invites test coverage, reproduction, and release verification | Adding unit/integration tests, reproducing bug reports, or verifying examples on fresh environments | `testing`: Verify quickstart instructions on Windows PowerShell and post any failing step |
| `research` | Identifies analysis, standards mapping, and literature synthesis | Comparing security tools, summarizing ecosystem standards, or triaging open community questions | `research`: Compare existing SPDX/CycloneDX examples across two project guides |
| `mentoring` | Marks tasks paired with guided support or mentorship cohorts | Scoped issues where a maintainer or experienced contributor commits to answering design questions or reviewing drafts | `mentoring` + `help wanted`: Implement contributor onboarding checklist with biweekly async feedback |
| `community` | Highlights outreach, event support, triage, and welcome workflows | Reviewing incoming questions, organizing office-hours topics, updating event recaps, or welcoming newcomers | `community`: Draft summary notes from this month's office hours into the repository archive |
| `accessibility` | Flags improvements for readability, assistive tech, and plain language | Fixing heading hierarchy, descriptive link text, alt text for images, table clarity, or jargon reduction | `accessibility` + `documentation`: Replace "click here" links and add missing image alt text in `docs/` |

#### Keeping Labels Accurate and Current

Unmaintained labels frustrate newcomers more than having no labels at all. To keep shared labels trustworthy:

1. **Require context before labeling `good first issue`:** Link exact files, tests, and local verification commands; avoid labeling work that depends on unresolved design debates or private credentials.
2. **Audit labels during routine triage:** Remove `good first issue` if scope expands, a pull request is already active, or the underlying files have changed significantly.
3. **Combine scope and area labels:** Pairing `good first issue` with `documentation`, `testing`, or `accessibility` helps contributors match both their available time and their strengths.
4. **Clarify claim and handoff norms:** State whether contributors should comment before starting and reopen or re-label stale claims politely if priorities shift.

### 2.4 Maintaining Beginner-Friendly Issues

Before keeping a beginner-friendly issue open in the backlog, verify six quick checks:

1. **Suitability:** Confirm the task avoids undocumented architecture or private access.
2. **Complete context:** Point directly to relevant files, tests, and style conventions.
3. **Honest prerequisites:** State any required runtime, container tool, or domain background upfront.
4. **No hidden blockers:** Avoid requiring off-repo coordination unless that path is explained cleanly.
5. **Fresh status:** Keep labels aligned with actual PR and backlog status.
6. **Accessible help path:** Name the public comment thread or chat channel for clarifying questions.

### 2.5 Helping Newcomers Choose a Technical Initiative and Initial Task

Newcomers often struggle to pick among many OpenSSF Working Groups, Special Interest Groups, and software projects, or feel unsure whether they must attend live calls before helping. Without requiring a new centralized directory or bespoke onboarding portal, TI maintainers can make entry paths clear:

- **Point to OpenSSF's existing discovery pages:** Link from project READMEs or onboarding docs to [Getting Started with OpenSSF](https://openssf.org/getinvolved/), [OpenSSF Working Groups](https://openssf.org/community/openssf-working-groups/), and [OpenSSF Projects](https://openssf.org/projects/) so contributors can compare active groups and tools.
- **Describe your TI concisely in `README.md`:** In two or three sentences near the top of the repository, explain *what the initiative produces*, *who uses it*, *current focus areas*, and *where async work happens*.
- **Clarify meetings vs. asynchronous participation:** State explicitly when Working Group meetings are optional and show how contributors can review agendas, pick up labeled issues, or leave comments without joining a live call.
- **Highlight one or two starter tasks:** Pin a small set of current `good first issue` or `help wanted` items—such as verifying a quickstart or clarifying a doc section—so newcomers do not have to triage the entire backlog to start.
- **Support evolving interests:** Normalize contributors testing a small issue in one TI and moving to another group whose focus or schedule fits better.

### 2.6 Making Technical Initiative Outputs Easier to Adopt Incrementally

Many Technical Initiative specifications, frameworks, and tools cover broad security domains that can overwhelm adopters with limited engineering time. Maintainers can make TI outputs practical to adopt in small, independent steps without dictating a single technical architecture:

- **Provide a short quickstart or implementation guide:** Offer a concise "first 15–30 minutes" starting path focused on one concrete benefit before linking to full reference specs.
- **Distill long documents into actionable checklists:** Group recommendations into clear, verifiable checks so teams can verify one area at a time.
- **Keep documentation standalone where possible:** Write sub-guides and reference pages so adopters can read one topic without first reading an entire multi-chapter specification.
- **Include small, reproducible examples:** Pair guidance with minimal sample configurations, workflows, or fixtures that adopters can run and adapt locally.
- **Structure modular recommendations with explicit prerequisites:** Label each practice or control with what it assumes (for example, version control, CI, or existing SBOM tooling) so organizations know where to begin and what comes next.
- **Define an incremental adoption path:** Show a sensible order—such as "baseline step → intermediate hardening → optional advanced practices"—so consumers can make steady, measurable progress over time.

---

## 3. Supporting Asynchronous Participation

OpenSSF communities span global time zones, jobs, caregiving, and coursework. Requiring synchronous meeting attendance to follow decisions or contribute excludes capable participants.

### 3.1 Meeting Accessibility

When a project holds live calls, adopt simple habits so remote or async contributors stay included:

- **Publish agendas in advance:** Share topics ahead of time in a public issue, document, or mailing list so absent contributors can add written comments beforehand.
- **Share clear logistics:** Include date, UTC time alongside local-time hints, calendar link, and joining instructions.
- **Post prompt written notes:** Store readable summaries in a public doc or repository file linked from the README or meeting issue.
- **Record decisions and context:** Capture *what* was decided, *why*, and alternatives considered rather than relying solely on raw transcripts.
- **Track action items in public issues:** Link next steps back to repository issues where work takes place.
- **Pair recordings with written recaps:** When recordings are shared in line with OpenSSF/Linux Foundation policies, summarize key takeaways in text so contributors do not have to watch an entire video to catch up.

### 3.2 Asynchronous Discussions

Keep substantive technical and community conversations in durable, searchable spaces:

- **GitHub issues:** Best for scoped tasks, bug reports, and proposal feedback.
- **Pull request reviews:** Best for line-level code, test, and documentation discussions.
- **Mailing lists:** Best for formal announcements, broad notices, and cross-group coordination.
- **Community chat (Slack):** Best for quick questions and informal coordination; summarize any resulting agreements back into the relevant GitHub issue or mailing list.
- **Discussion threads (such as GitHub Discussions):** Helpful for open-ended design exploration before opening concrete implementation issues.

Avoid finalizing project direction solely in private direct messages or undocumented side calls. If a quick call resolves a blocker, post a brief public summary in the issue thread so others can follow and respond.

### 3.3 Decision Transparency

When documenting a decision reached in a meeting or thread, record enough context for someone reading weeks later to follow the reasoning:

- **Decision:** Clear statement of what was agreed.
- **Context:** The problem, constraint, or user need that prompted it.
- **Alternatives considered:** Options discussed and why they were deferred.
- **Action items and owners:** Specific follow-up issues and volunteers (if assigned).
- **Review conditions:** Open questions, feedback windows, or criteria for revisiting.

### 3.4 Response Expectations

Contributors benefit from knowing realistic turnaround times, while maintainers need sustainable boundaries:

- State typical review or triage timeframes in `CONTRIBUTING.md` or issue guidance (for example, acknowledging new PRs within a few business days while noting complex changes take longer).
- Note known quiet periods such as major conferences, holidays, or release freezes.
- Invite contributors to post a polite follow-up comment if an issue or pull request goes unanswered past the stated window.

*(See [Section 9.3](#93-asynchronous-contribution-proposal-snippet) for a portable example of framing an asynchronous proposal.)*

---

## 4. Supporting First-Time Contributors

A contributor's first interaction strongly influences whether they stay engaged. Maintainers do not need to solve tasks for newcomers, but clear orientation prevents avoidable confusion.

### 4.1 Welcoming Contributions and Workflow Context

- **Acknowledge effort promptly:** Thank contributors for taking time to report an issue, verify a bug, ask a question, or open a pull request.
- **Treat honest questions as documentation signals:** When something trips up a newcomer, use that feedback to clarify project docs.
- **Explain automated checks and workflows:** When a repository runs checks such as linters or Developer Certificate of Origin (DCO) sign-offs, explain *why* the check exists and point to safe remediation steps instead of leaving a generic failure message. Keep requirements accurate to the repository: for instance, the [WG-BEAR Technical Charter](https://github.com/ossf/wg-bear/blob/main/CHARTER.md) requires [DCO](https://github.com/ossf/tac/blob/main/dco.md) `Signed-off-by` sign-off on inbound code contributions and specifies CC BY 4.0 for documentation, while some OpenSSF repositories configure automated DCO checks across every pull request commit.

### 4.2 Providing Guidance

Contributors arrive as students, security practitioners, technical writers, or engineers new to a repository's stack:

- Point to a quick overview of repository structure when a change spans multiple directories.
- State exact local commands for running tests, builds, or documentation checks.
- Explain review expectations upfront (how many approvals are required and whether CI checks must pass before merge).
- Define project-specific acronyms on first mention in issues and reviews.

### 4.3 Communicating Next Steps

Unclear post-review status is a common reason first-time pull requests stall. Make next steps explicit:

- **What looks ready:** Confirm which parts of the change already pass review.
- **What needs revision (`[Required]`):** List specific blocking changes cleanly.
- **What is optional (`[Optional]`):** Separate nice-to-have improvements or follow-up ideas so contributors do not feel pressured to expand scope.
- **Where to go next:** Explain what happens after merge (release, doc update, or WG recap) and, if requested, suggest one follow-up issue.

#### Examples of Effective Maintainer Responses

- **Helping a newcomer fix a failed DCO check in short steps (when enabled by CI):**
  > "Thanks for opening your first PR—the content changes look solid! Our CI checks every commit for a DCO `Signed-off-by` line (per repository rules). To finish up:
  > 1. `[Required]` Check which commit(s) lack sign-off in your PR's Checks tab. If only your latest commit on your own feature branch is missing it, run `git commit --amend -s --no-edit` and push with `git push --force-with-lease`.
  > 2. `[Required]` If multiple earlier commits are missing sign-off, check our contribution guide or ask here before rebasing history so we can walk through the cleanest fix.
  > 3. `[Optional]` Feel free to ping me here once checks turn green and I will take another look."
- **Keeping scope manageable during review:**
  > "Thank you for putting this update together. The structure addresses the issue well. Before merging: `[Required]` please fix the two broken anchor links noted inline. I also left one `[Optional]` wording suggestion—feel free to skip it if you prefer to keep the diff small."
- **Closing the loop after merge:**
  > "Merged—thank you for updating the prerequisites and confirming the setup command! If you would like another small task, Issue #XX covers checking whether the contributor FAQ needs the same runtime note."

### 4.4 Communicating Clearly Across Languages and Backgrounds

OpenSSF communities collaborate globally across many native languages, communication styles, and technical traditions. Reviewers and maintainers can make feedback more accessible by:

- **Using clear, direct phrasing:** Prefer plain, literal sentences ("Rename `parse_url` to avoid shadowing...") over indirect hints ("Maybe we could rethink this naming?").
- **Avoiding idioms, slang, and unnecessary jargon:** Expressions like "hit the ground running," "ballpark," or "bikeshedding" often do not translate cleanly and obscure meaning.
- **Explaining unfamiliar terms:** Briefly define domain or project-specific terms (for example, SBOM, DCO, or SLSA) or link to a definition on first mention.
- **Making feedback specific and actionable:** Point directly to the file, line, or behavior at issue and show an example of the desired change.
- **Separating writing polish from technical merit:** Never treat non-native phrasing or minor grammar differences as an indicator of engineering ability; focus feedback on clarity for readers and offer suggested wording when helpful.
- **Allowing time for async clarification:** Give contributors across time zones breathing room to read feedback, ask follow-up questions, and respond without pressure for immediate chat turnaround.

---

## 5. Constructive Pull Request Reviews

Reviews are collaborative quality conversations, not compliance tests. Consistent, respectful review habits strengthen code and documentation while keeping contributors engaged.

### 5.1 Actionable Feedback

Review comments are easiest to act on when each comment:

1. **Identifies the location:** Names the exact file, section, or behavior in question.
2. **Explains the impact:** Connects the note to correctness, security, clarity, accessibility, or user outcomes.
3. **Suggests a direction:** Offers a concrete fix or example rather than leaving the author guessing.
4. **Cites documented conventions:** Links to written project standards instead of unwritten preferences.
5. **Marks priority clearly:** States whether the item blocks merge.

### 5.2 Required Versus Optional Changes

Plain-text labels help contributors prioritize changes reliably without relying on color or tone:

- **`[Required]` (Blocking):** Must be resolved before merge (for example, broken behavior, security defects, broken links, missing tests, or missing repository-required license/DCO trailers).
- **`[Recommended]` (Non-blocking):** Meaningful clarity or maintainability improvement worth discussing or applying if straightforward.
- **`[Optional]` (Suggestion):** Minor stylistic or wording preference the author may safely skip.
- **`[Question]`:** A clarifying question to understand intent or constraints before requesting changes.

### 5.3 Respectful Review Communication

Keep feedback focused on the artifact (code, docs, tests, or design) rather than the author:

| Area | Unhelpful feedback | Improved alternative |
|---|---|---|
| **Code** | "This is wrong. Fix it." | "`[Required]` This parser assumes a non-empty list and raises an index error on `[]`. Could you add a guard for empty input and a test covering it?" |
| **Documentation** | "This section is confusing and way too wordy." | "`[Recommended]` Readers new to OpenSSF may not recognize `TI` here. Could we spell out 'Technical Initiative (TI)' on first use and convert the third paragraph into a short bulleted list?" |
| **Testing** | "No tests? Not merging this." | "`[Required]` Thanks for fixing the timeout bug. To guard against regressions, could you add a unit test confirming the retry loop stops after `max_retries`? Happy to point to an existing example in `tests/`." |
| **Design** | "Why would you do it this way? We never do that." | "`[Question]` Adding a separate config file here creates another setup step for small repos. Could this option live in the existing environment config, or is there a constraint requiring a separate file?" |

### 5.4 Transparent Review Decisions

- **Approvals:** State what looks ready and whether another approval or CI check is needed before merge.
- **Requested changes:** Summarize blocking items in the main review note so authors do not have to hunt through long threads.
- **Out-of-scope or declined PRs:** Explain the reason respectfully, acknowledge the contributor's effort, and point to an alternative repo or issue if known.
- **Delays and conflicting reviews:** Post a quick update if capacity delays review, and reconcile conflicting maintainer comments directly in-thread so contributors have one clear path forward.

> **Governance alignment:** Review habits complement—and never override—repository branch protection rules, approval thresholds, or Technical Charter policies.

---

## 6. Recognizing Contributions

Measuring project health strictly by lines of code or merged feature PRs overlooks work that keeps communities usable, secure, and sustainable. Beyond code, recognize and credit all contribution types listed in [Section 2.3](#23-suggested-contribution-labels-and-task-types)—including documentation, testing, research, accessibility fixes, issue triage, community support, outreach, and mentoring.

### Practical Ways to Acknowledge Contributions

- **Credit contributors publicly (with consent):** Acknowledge writers, reviewers, bug reporters, triagers, and community facilitators in release notes, meeting minutes, and Working Group updates.
- **Leave specific appreciation:** Post genuine, concrete thank-you notes when someone provides clean reproduction steps, catches an edge case, or answers a newcomer's question.
- **Create pathways into leadership:** Invite steady contributors across non-code and code workstreams to join roadmap planning or become Collaborators under the repository's Technical Charter process (for example, [WG-BEAR CHARTER.md](https://github.com/ossf/wg-bear/blob/main/CHARTER.md)).
- **Avoid distorted leaderboards:** Skip commit-count rankings or automated point systems, which incentivize low-value churn and undervalue thoughtful review, research, and mentoring.

---

## 7. Contributor Engagement and Retention

Healthy retention comes from predictable, respectful collaboration rather than pressure to maintain continuous activity. Contributors frequently balance open source alongside jobs, study, and personal commitments.

- **Acknowledge PRs and issues early:** Even a short "Thank you, I will review this later this week" confirms a contribution was seen.
- **Communicate delays proactively:** Let contributors know openly when maintainer capacity is tight.
- **Check unanswered questions:** Periodically scan open issues and discussions for stalled newcomer questions.
- **Keep project state easy to catch up on:** Updated roadmaps, public notes, and milestone links let returning contributors re-orient quickly after time away.
- **Suggest natural next steps:** When someone finishes a task and wants more, offer one or two concrete follow-ups matching their interests.
- **Support graceful handoffs:** If a contributor needs to pause mid-issue, thank them for what they uncovered, ask them to leave a short status note in the issue, and keep the task open for others without blame.
- **Connect contributors with peers:** Introduce contributors exploring overlapping areas so knowledge spreads across the community.

---

## 8. Practical Maintainer Self-Assessment Checklist

Use this lightweight checklist for periodic reflection within a project team. It carries no scores, tiers, or compliance audits.

### Entry Paths & Contribution Opportunities

- [ ] Does `README.md` summarize what the TI produces, where async work happens, and how to find starter tasks?
- [ ] Are issues understandable without private or meeting-only context?
- [ ] Are acceptance criteria and prerequisites stated honestly?
- [ ] Are tasks offered at multiple scopes—including small tasks suitable for async handoffs?
- [ ] Are contribution labels (such as `good first issue`, `help wanted`, `documentation`, `testing`, `accessibility`) accurate and current?
- [ ] Are TI outputs structured for incremental adoption (quickstarts, checklists, examples)?

### Asynchronous Participation & Communication

- [ ] Are meeting agendas shared in advance and notes/decisions posted publicly?
- [ ] Can contributors participate meaningfully without attending live meetings?
- [ ] Is feedback written in plain, literal language free of idioms and unexplained jargon?
- [ ] Do response expectations and review timelines account for global time zones?

### First-Time Support, Reviews & Recognition

- [ ] Are first-time contributors welcomed and given clear setup/workflow context (including DCO guidance where applicable)?
- [ ] Do reviews distinguish `[Required]` changes from `[Recommended]` and `[Optional]` suggestions?
- [ ] Are non-code contributions acknowledged alongside code in notes, releases, and collaborator pathways?

---

## 9. Reusable Markdown Snippets and Examples

These adaptable Markdown snippets are ready to copy into repository docs, issue bodies, or pull requests using clear `<placeholders>`. They are plain-Markdown examples rather than repository-specific `.github/ISSUE_TEMPLATE/` configuration files.

### 9.1 Adaptable Issue-Body Snippet

Copy this into a GitHub issue body (the issue title goes into GitHub's separate title field):

```markdown
## Problem
<!-- What gap, defect, or documentation need does this issue address? -->

## Background
<!-- Relevant context so someone new to the repository understands why this matters. -->

## Expected Outcome
<!-- What will exist or behave differently once this issue is resolved? -->

## Scope
- **In scope:** <!-- Specific files, components, or tasks included. -->
- **Out of scope:** <!-- Related work intentionally deferred to separate issues. -->

## Acceptance Criteria
- [ ] <!-- Specific, verifiable check 1 -->
- [ ] <!-- Specific, verifiable check 2 -->
- [ ] <!-- Documentation or tests updated, if applicable -->

## Prerequisites
<!-- Tools, permissions, or background knowledge required (or "None beyond basic Git/Markdown"). -->

## References
- <!-- Link to relevant file, line range, or prior discussion -->

## How to Ask Questions
Comment directly on this issue or ask in `<project-chat-channel>` before starting if any step or requirement is unclear.
```

### 9.2 Standard README "How to Contribute" Snippet

Technical Initiatives can adapt this snippet into `README.md` (replacing `<placeholders>` with repository-specific details):

```markdown
## How to Contribute

We welcome contributions of all kinds—including code, documentation, testing, bug reproduction, research, accessibility improvements, and community support. You do not need to attend live meetings to participate meaningfully.

- **Find open tasks:** Browse our [issue tracker](<repo-issues-url>) for labeled tasks:
  - [`good first issue`](<repo-issues-url>?q=is%3Aopen+label%3A%22good+first+issue%22) for small, self-contained starter tasks
  - [`help wanted`](<repo-issues-url>?q=is%3Aopen+label%3A%22help+wanted%22) for broader code, `documentation`, `testing`, `research`, or `accessibility` needs
- **Participate asynchronously:** Review open issues and PRs, leave feedback in threads, or share updates in `<async-discussion-channel-or-mailing-list>`. If you only have 20–30 minutes, feel free to verify a doc step, test a quickstart, and post what worked or failed directly on the relevant issue.
- **Ask questions:** Comment directly on the issue you are interested in or ask in `<project-chat-channel>` (see our `<meeting-notes-url>` for past decisions and context).
- **Project guidelines:** Before submitting a pull request, read our [Contributing Guide](<repo-contributing-url>) (including any commit/DCO sign-off requirements) and our [Code of Conduct](<repo-code-of-conduct-url>).
```

### 9.3 Asynchronous Contribution Proposal Snippet

```markdown
## Proposal Summary
<!-- Clear, specific summary of the proposed change or improvement. -->

## Problem or Opportunity
<!-- What friction, gap, or community need motivates this proposal? -->

## Proposed Approach
<!-- Concrete description of what you plan to change or introduce. -->

## Expected Outcome
<!-- How adopters, contributors, or maintainers will benefit if adopted. -->

## Relevant Links
- <!-- Related issues, PRs, meeting notes, or mailing-list threads -->

## Feedback Requested
<!-- Specific questions you want maintainers or community members to weigh in on. -->

## Next Steps
- **Feedback window:** <!-- Suggested date for async comments before implementation begins -->
- **Proposed follow-up:** <!-- Draft PR, follow-up issue, or optional agenda slot -->
```

### 9.4 Constructive Pull Request Review Examples

- **Requesting a code change:**
  > "`[Required]` In `parse_config()`, missing environment variables currently return `None`, triggering an unhandled `AttributeError` on line 42. Could you add an explicit fallback or raise a clear error message when unset?"
- **Requesting documentation clarity:**
  > "`[Recommended]` The setup instructions reference the verification script without noting whether Python 3.11+ is required. Adding the minimum version and exact command would help newcomers avoid setup failures."
- **Asking for tests:**
  > "`[Required]` Thanks for fixing path normalization! Could you add a unit test covering Windows backslashes (`\`) so this stays protected against regressions?"
- **Explaining a security/policy constraint:**
  > "`[Required]` Thanks for proposing this GitHub Actions update. Right now it sets `contents: write` across the whole workflow. Before merging, could you scope `permissions` to `contents: read` at the top level to match least-privilege repository practices?"
- **Offering a non-blocking suggestion:**
  > "`[Optional]` Consider extracting these three repeated URL checks into a shared helper for readability. Happy to merge as-is if you prefer keeping the diff minimal."

---

## 10. Further Resources

### OpenSSF and WG-BEAR Documentation

- [Getting Started with OpenSSF](https://openssf.org/getinvolved/) — OpenSSF's newcomer hub covering onboarding tracks, working groups, community calendars, and Slack without requiring member affiliation (existing OpenSSF newcomer resource referenced in Issue #8 discussions).
- [From Beginner to Builder: Understanding OpenSSF Community and Working Groups](https://openssf.org/blog/2025/08/08/from-beginner-to-builder-understanding-openssf-community-and-working-groups/) and [Your First Code Contribution](https://openssf.org/blog/2025/09/22/from-beginner-to-builder-your-first-code-contribution/) — Step-by-step OpenSSF walkthroughs on choosing groups and making a first pull request.
- [OpenSSF Working Groups](https://openssf.org/community/openssf-working-groups/) and [OpenSSF Projects](https://openssf.org/projects/) — Overviews of active Working Groups, SIGs, and projects to help newcomers find an initiative that matches their interests.
- [OpenSSF TAC DCO Guidance](https://github.com/ossf/tac/blob/main/dco.md) and [OpenSSF TAC Project Lifecycle Process](https://github.com/ossf/tac/blob/main/process/project-lifecycle.md) — Foundation-level guidance on Developer Certificate of Origin sign-offs and TAC project lifecycle governance.
- [OpenSSF BEAR Working Group Issue #8](https://github.com/ossf/wg-bear/issues/8) — Originating issue capturing community discussion on entry barriers, async participation, and incremental TI adoption.
- WG-BEAR example policies: [README](https://github.com/ossf/wg-bear), [CONTRIBUTING.md](https://github.com/ossf/wg-bear/blob/main/CONTRIBUTING.md), [Code of Conduct](https://github.com/ossf/wg-bear/blob/main/code-of-conduct.md), [Technical Charter](https://github.com/ossf/wg-bear/blob/main/CHARTER.md), [SECURITY.md](https://github.com/ossf/wg-bear/blob/main/SECURITY.md), and [Roadmap](https://github.com/ossf/wg-bear/blob/main/Roadmap.md).

### Broader Open-Source Community Resources

- [Open Source Guides: Building Welcoming Communities](https://opensource.guide/building-community/) — Practical maintainer advice on welcoming newcomers, labeling issues, sharing documentation, and delegating ownership.
- [Open Source Guides: How to Contribute to Open Source](https://opensource.guide/how-to-contribute/) — Accessible introduction to issues, forks, pull requests, and reviews that TI maintainers can share directly with first-time contributors.
- [CHAOSS Metrics Model: Community Welcomingness](https://chaoss.community/kb/metrics-model-community-welcomingness/) — Framework for reflecting on responsiveness, inclusive leadership, and newcomer experience (referenced here for qualitative reflection rather than scoring or leaderboards).
