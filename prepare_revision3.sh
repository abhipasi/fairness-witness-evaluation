#!/usr/bin/env bash
# Builds the revision3/ folder inside your clone of fairness-witness-evaluation.
# Usage (from inside the cloned repository, in WSL):
#   bash prepare_revision3.sh <path-to-Zenodo_deposit_kit_v3_FINAL.zip> <path-to-FW_results_bundle_26Nov.tgz>
set -euo pipefail
KIT="$1"; BUNDLE="$2"
[ -d .git ] || { echo "Run this inside the cloned repository"; exit 1; }
[ -e revision3 ] && { echo "revision3/ already exists; remove it first"; exit 1; }

echo "$(echo 92f45a1b2f194ebed7782409ae58a6423b7b6593ad892303a2da5aa8d2c08cbb)  $BUNDLE" | sha256sum -c -

T=$(mktemp -d)
unzip -q "$KIT" -d "$T/kit"
mkdir -p revision3/run_package revision3/validation_evidence revision3/w1024_addendum revision3/results "$T/tr"
unzip -q "$T/kit/Fairness_Witness_AWS_Run_Package_22Nov_v3.zip" -d revision3/run_package
unzip -q "$T/kit/Validation_Evidence_22Nov_v3.zip"            -d revision3/validation_evidence
unzip -q "$T/kit/W1024_addendum_26Nov.zip"                    -d revision3/w1024_addendum
unzip -q "$T/kit/Revision3_analysis_trace.zip"                -d "$T/tr"
mv "$T/tr/trace" revision3/analysis
tar xzf "$BUNDLE" -C revision3/results
cp "$T/kit/LICENSE" "$T/kit/CITATION.cff" .
rm -rf "$T"

# GitHub refuses files over 100 MB; this chain file is on Zenodo instead.
rm -f revision3/results/paired_main/b00_paced/hosts/virginia1/chain.jsonl
find revision3 -name __pycache__ -type d -prune -exec rm -rf {} +

echo "Files over 50 MB (should be none):"; find revision3 -type f -size +50M
echo "Total:"; du -sh revision3; find revision3 -type f | wc -l
