# *****************************************************************************
# Copyright (c) 2026 Calypso Networks Association https://calypsonet.org/     *
#                                                                             *
# This program and the accompanying materials are made available under the    *
# terms of the Eclipse Public License 2.0 which is available at               *
# http://www.eclipse.org/legal/epl-2.0                                        *
#                                                                             *
# SPDX-License-Identifier: EPL-2.0                                            *
# *****************************************************************************/

import os
import re

from conan import ConanFile
from conan.tools.build import can_run
from conan.tools.cmake import CMake, CMakeDeps, CMakeToolchain, cmake_layout
from conan.tools.env import VirtualRunEnv
from conan.tools.files import copy, load


class KeypleCardCalypsoCryptoPkiCppLibConan(ConanFile):
    name = "keyple-card-calypso-crypto-pki-cpp-lib"
    license = "EPL-2.0"
    author = "Calypso Networks Association <https://calypsonet.org/>"
    url = "https://github.com/eclipse-keyple/keyple-card-calypso-crypto-pki-cpp-lib"
    homepage = "https://keyple.org/"
    description = "C++ implementation of the Eclipse Keyple Calypso PKI crypto extension"
    topics = ("keyple", "calypso", "pki")

    package_type = "library"
    settings = "os", "arch", "compiler", "build_type"

    options = {
        "shared": [True, False],
        "fPIC": [True, False],
        "with_tests": [True, False],
        # Legacy toolchains (no C++20 compiler): use Botan 2.19 (C++11,
        # end-of-life) instead of Botan 3 (C++20, default).
        "use_botan2": [True, False]
    }

    default_options = {
        "shared": True,
        "fPIC": True,
        "with_tests": False,
        "use_botan2": False
    }

    exports_sources = [
        "include/*",
        "src/*",
        "CMakeLists.txt",
        "LICENSE",
        "NOTICE.md"
    ]

    def config_options(self):
        if self.settings.os == "Windows":
            self.options.rm_safe("fPIC")

    def configure(self):
        if self.options.shared:
            self.options.rm_safe("fPIC")
        # Minimized Botan build, limited to the primitives used by this
        # library (big integers, SHA-256, ECDSA on secp256r1): much faster to
        # build, smaller, and not exposed to compilation issues in unrelated
        # modules (e.g. Botan 3.14.1's FFI module does not build with MSVC
        # 19.50). The required dependencies (bigint, pubkey, ...) are resolved
        # by Botan's configure script.
        if self.options.use_botan2:
            self.options["botan"].enable_modules = "ecdsa,emsa1,sha2_32"
        else:
            self.options["botan"].enable_modules = "ecdsa,pcurves_secp256r1,sha2_32"

    def set_version(self):
        cmake_lists = load(self, os.path.join(self.recipe_folder, "CMakeLists.txt"))
        match = re.search(r"VERSION\s+(\d+\.\d+\.\d+)", cmake_lists)
        self.version = match.group(1)

    def layout(self):
        cmake_layout(self)

    def requirements(self):
        self.requires("keypop-calypso-card-cpp-api/[~2.2.0]", transitive_headers=True)
        self.requires("keypop-calypso-crypto-asymmetric-cpp-api/[~0.2.0]", transitive_headers=True)
        self.requires("keyple-util-cpp-lib/[~2.4.1]", transitive_headers=True)
        # Botan is a private implementation detail: it never appears in the
        # public headers, so its headers are not propagated to consumers. Only
        # its primitives (big integers, SHA-256, ECDSA) are used, which are
        # available in both Botan 2 and Botan 3.
        if self.options.use_botan2:
            # End-of-life, but C++11: for legacy toolchains only.
            self.requires("botan/2.19.5")
        else:
            # Botan 3 requires C++20: when the Conan profile in use targets an
            # older standard, it must be overridden for Botan only, e.g. with
            # '-s botan/*:compiler.cppstd=20'.
            self.requires("botan/[~3.14]")

    def build_requirements(self):
        if self.options.with_tests:
            # 1.12.1 is the last GoogleTest release still compiling as C++11,
            # matching this project's CMAKE_CXX_STANDARD.
            self.test_requires("gtest/1.12.1")

    def generate(self):
        tc = CMakeToolchain(self)
        tc.variables["LIBRARY_TYPE"] = "SHARED" if self.options.shared else "STATIC"
        tc.variables["BUILD_TESTING"] = bool(self.options.with_tests)
        tc.generate()
        CMakeDeps(self).generate()
        if self.options.with_tests:
            VirtualRunEnv(self).generate()

    def build(self):
        cmake = CMake(self)
        cmake.configure()
        cmake.build()
        if self.options.with_tests and can_run(self):
            bin_dir = os.path.join(self.build_folder, "bin")
            if self.settings.os == "Windows":
                bin_dir = os.path.join(bin_dir, str(self.settings.build_type))
            bin_name = "keyplecardcalypsocryptopkicpplib_ut.exe" if self.settings.os == "Windows" else "keyplecardcalypsocryptopkicpplib_ut"
            self.run(os.path.join(bin_dir, bin_name), env="conanrun")

    def package(self):
        copy(self, "LICENSE", src=self.source_folder, dst=os.path.join(self.package_folder, "licenses"))
        cmake = CMake(self)
        cmake.install()

    def package_info(self):
        self.cpp_info.libs = ["keyplecardcalypsocryptopkicpplib"]
        self.cpp_info.set_property("cmake_file_name", "keyple-card-calypso-crypto-pki-cpp-lib")
        self.cpp_info.set_property("cmake_target_name", "Keyple::Card::Calypso::Crypto::Pki")

    def package_id(self):
        self.info.options.rm_safe("with_tests")
