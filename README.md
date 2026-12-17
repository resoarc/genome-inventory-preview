# Genome inventory preview

Existing early-stage implementation of ResoArc Genome, a local static inventory and candidate extraction tool. It indexes Python functions and classes, records hashes and lexical dependency hints, searches candidate metadata and exports explicitly approved components into quarantine.

Python 3.10+, standard library only.

    python -m unittest -v
    python genome_core.py scan ./sample --project demo --out registry.json
    python genome_core.py search registry.json add

Use only source you own or have permission to analyze. Approval attestations are supplied by the caller, not independently authenticated. Export does not establish ownership, quality, dependencies or reuse readiness. Metadata may contain confidential names and hashes. The optional HTTP interface has no authentication and must remain local; do not expose it to a network. Use trusted test inputs in an isolated environment. This is an older standalone prototype, not the current full Genome/RAC system.

Tests use synthetic fixtures. AI-assisted development. No open-source license is assigned to this preview yet.

https://resoarc.com/
