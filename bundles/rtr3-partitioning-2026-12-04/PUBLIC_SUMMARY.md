# RTR-2 — distillation does not recover a bounded library

**Status:** AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL · LEVEL E: NOT ESTABLISHED

**Headline.** RTR-3: partitioning 64 0.076 vs recency 0.194 (H02 -0.118); GROW 0.584; non-inferiority to GROW fails.

**Scale.** 9,216 generation-experiments, 1,179,648 sealed task evaluations, 192 paired worlds, 0 model calls.

**Question.** Is the multi-generation wall in the search or in what a bounded memory keeps?

**Answer.** Partitioning is not a substitute for capacity either. At an identical search budget, reserving a regime quota at 64 items reaches 0.076 against recency 0.194, utility 0.273 and the unbounded reference 0.584. The ceiling is set by the number of stored distinct behaviours, not by how the bounded set is chosen.
