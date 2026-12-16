// SPDX-License-Identifier: MIT

#include "loader.hpp"

#include <cstdio>
#include <string>

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: lkmloader MODULE [PARAMETER...]\n");
        return 2;
    }

    std::string parameters;
    for (int index = 2; index < argc; ++index) {
        if (!parameters.empty())
            parameters.push_back(' ');
        parameters += argv[index];
    }

    return lkmloader::load_module(argv[1], parameters) ? 0 : 1;
}
