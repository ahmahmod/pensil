#!/bin/bash

for bin_file in *.bin; do
    base_name="${bin_file%.bin}"

    echo "Processing $bin_file ..."

    # Step 1: Generate manifest JSON
    ../RIOT/dist/tools/suit/gen_manifest.py \
        --urlroot coap://[2001:db8::1]/ \
        --uuid-class native \
        --seqnr 1 \
        -o "${base_name}.tmp" \
        "${bin_file}:0:ram:0"

    # Step 2: Create SUIT manifest from JSON
    ../RIOT/dist/tools/suit/suit-manifest-generator/bin/suit-tool \
        create -f suit -i "${base_name}.tmp" -o "${base_name}_manifest"

    # Step 3: Sign the manifest
    ../RIOT/dist/tools/suit/suit-manifest-generator/bin/suit-tool \
        sign -k ../RIOT/keys/default.pem -m "${base_name}_manifest" -o "${base_name}_manifest.signed"

    echo "Done with $bin_file"
done

