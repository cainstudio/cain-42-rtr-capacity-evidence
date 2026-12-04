# RTR-2 — distillation does not recover a bounded library

**Status:** AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL · LEVEL E: NOT ESTABLISHED

**Headline.** RTR-2: distillation 64 0.191 vs recency 0.199 (H02 -0.008); GROW 0.581; non-inferiority to GROW fails.

**Scale.** 8,064 generation-experiments, 1,032,192 sealed task evaluations, 192 paired worlds, 0 model calls.

**Question.** Is the multi-generation wall in the search or in what a bounded memory keeps?

**Answer.** Composition is not compression. At an identical search budget, distilling pairs into one item reaches 0.191 against recency 0.199 and the unbounded reference 0.581. The library's capability comes from the diversity of its items, not from their count alone; composing two items does not preserve the two capabilities a sealed task may need.
