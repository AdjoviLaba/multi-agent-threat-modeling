# Architecture-change variants (adaptation trigger T2)

`variants.yaml` describes variants derived from ACSE-Eval scenarios by unambiguous textual edits of their CDK code: an added weakness, a removed weakness, an added component. `build_variants.py` materialises them into `datasets/changes/<id>/` (git-ignored) with the same layout as a raw scenario, so `load_scenario(id, root=datasets/changes)` works unchanged.

The `expected` block of each variant (threats that should appear or disappear in the reference model) must be written and validated by a security expert before any adaptation metric is computed; until then the variants only exercise the mechanism. Record the validator and date in `validated_by`.
