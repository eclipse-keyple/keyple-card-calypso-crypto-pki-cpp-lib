# *****************************************************************************
# Copyright (c) 2026 Calypso Networks Association https://calypsonet.org/     *
#                                                                             *
# This program and the accompanying materials are made available under the    *
# terms of the MIT License which is available at                              *
# https://opensource.org/licenses/MIT.                                        *
#                                                                             *
# SPDX-License-Identifier: MIT                                                *
# *****************************************************************************/

SET(EXECTUABLE_NAME keyplecardcalypsocryptopkicpplib_ut)

INCLUDE_DIRECTORIES(

    ${CMAKE_CURRENT_SOURCE_DIR}
)

# Note: the unit tests only use the public headers of the library and are
# therefore built as C++11 (they don't depend on Botan).
ADD_EXECUTABLE(

    ${EXECTUABLE_NAME}

    ${CMAKE_CURRENT_SOURCE_DIR}/MainTest.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/AsymmetricCryptoCardTransactionManagerAdapterTest.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/CertificateUtilsTest.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/PkiExtensionServiceTest.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/Tn325Test.cpp
)

# GTest/GMock are supplied by Conan (test_requires) via CMakeDeps
FIND_PACKAGE(GTest REQUIRED CONFIG)
FIND_PACKAGE(keyple-util-cpp-lib REQUIRED CONFIG)

TARGET_LINK_LIBRARIES(

    ${EXECTUABLE_NAME}

    PRIVATE

    GTest::gtest
    GTest::gmock
    Keyple::Card::Calypso::Crypto::Pki
    Keyple::Util
)
