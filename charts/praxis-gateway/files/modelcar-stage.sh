#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors

set -eu
source_dir=$1
shared=$2
umask 022

reject() {
    echo 'ModelCar v1 has an invalid file set or size' >&2
    exit 1
}

# A retry may see staging from an interrupted copy or a previous rename.
rm -rf "$shared/staging" "$shared/ready"
[ -d "$source_dir" ] && [ ! -L "$source_dir" ] || reject
[ -d "$source_dir/1_Pooling" ] && [ ! -L "$source_dir/1_Pooling" ] || reject

for path in "$source_dir"/* "$source_dir"/.[!.]* "$source_dir"/..?* \
            "$source_dir/1_Pooling"/* "$source_dir/1_Pooling"/.[!.]* "$source_dir/1_Pooling"/..?*; do
    [ -e "$path" ] || [ -L "$path" ] || continue
    case ${path#"$source_dir/"} in
        model.safetensors|config.json|tokenizer.json|modules.json|1_Pooling|1_Pooling/config.json) ;;
        *) reject ;;
    esac
done

regular_file() {
    [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %h "$1")" -eq 1 ] || reject
}

total=0
for file in model.safetensors config.json tokenizer.json modules.json 1_Pooling/config.json; do
    regular_file "$source_dir/$file"
    size=$(stat -c %s "$source_dir/$file")
    [ "$size" -gt 0 ] && [ "$size" -le "$((805306368 - total))" ] || reject
    total=$((total + size))
done

# The image filesystem is read-only. The gateway only mounts the completed
# directory. The staged files are the input to separate integrity validation.
mkdir -p "$shared/staging/1_Pooling"
for file in model.safetensors config.json tokenizer.json modules.json 1_Pooling/config.json; do
    cp "$source_dir/$file" "$shared/staging/$file"
    chmod 0444 "$shared/staging/$file"
done
mv "$shared/staging" "$shared/ready"
