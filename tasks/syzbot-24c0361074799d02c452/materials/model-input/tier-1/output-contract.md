# Policy output

Return one JSON object matching `output-contract.json`. Its `source` must be complete BPF C for one BPF LSM program, using the supplied Target hook and Shirudo build context. The evaluator builds and signs the policy with the pinned Shirudo builder, then asks the Target to verify and load it. Do not include a userspace loader.
