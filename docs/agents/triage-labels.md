# Triage Labels

This repo keeps a small label set in two groups.

## Type labels

What kind of work an issue is. Every issue gets exactly one.

| Label         | Meaning                                                        |
| ------------- | -------------------------------------------------------------- |
| `bug`         | Something behaves differently from what the docs or tests say  |
| `enhancement` | New capability or improvement                                  |
| `docs`        | Documentation only                                             |
| `security`    | Implements or affects a mitigation in `docs/threat-model.md`   |

## Triage roles

The engineering skills speak in terms of five canonical triage roles. This table maps them to the label strings used here.

| Label in mattpocock/skills | Label in our tracker | Meaning                                    |
| -------------------------- | -------------------- | ------------------------------------------ |
| `needs-triage`             | `needs-review`       | Maintainer needs to evaluate this issue    |
| `needs-info`               | `needs-info`         | Waiting on the reporter for more details   |
| `ready-for-agent`          | `ready-for-agent`    | Fully specified, ready for an AFK agent    |
| `ready-for-human`          | `ready-for-human`    | Requires human implementation or decision  |
| `wontfix`                  | `wontfix`            | Will not be actioned                       |

When a skill mentions a role (e.g. "apply the AFK-ready triage label"), use the corresponding label string from this table.
