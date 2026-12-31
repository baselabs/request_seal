# 0010: Execute the shipped examples

Status: Accepted

## Context

Integration examples need to demonstrate the actual integration order,
including where to preserve signed bytes and how to handle refusal. Rendering
a Livebook can succeed even if its exporter skips cells.

## Decision

Evaluate published Elixir examples. Use Livebook's importer and exporter, and
reject warnings, unsupported cells, or omitted cells before executing each
standalone notebook. Bound notebook execution to 300 seconds and 1 MiB of
output.

## Consequences

[Executable Livebooks](../../livebooks/overview.md) lists the notebooks.
Examples exercise their stated inputs. A notebook using local fixtures cannot
establish acceptance by a deployed provider.
