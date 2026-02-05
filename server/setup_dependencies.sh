#!/bin/bash

# Setup script for Cypherock Server dependencies

set -e

echo "Setting up dependencies for Cypherock Server..."

# Create external directory if it doesn't exist
mkdir -p external
cd external

# Clone trezor-crypto if not present
if [ ! -d "trezor-crypto" ]; then
    echo "Cloning trezor-crypto..."
    git clone --depth 1 https://github.com/trezor/trezor-crypto.git
else
    echo "trezor-crypto already exists, skipping..."
fi

# Clone nanopb if not present
if [ ! -d "nanopb" ]; then
    echo "Cloning nanopb..."
    git clone --depth 1 https://github.com/nanopb/nanopb.git
else
    echo "nanopb already exists, skipping..."
fi

cd ..

echo ""
echo "Dependencies setup complete!"
echo ""
echo "To build the server:"
echo "  mkdir -p build && cd build"
echo "  cmake .."
echo "  make"
