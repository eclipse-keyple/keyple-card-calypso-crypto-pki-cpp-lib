#******************************************************************************
#* Copyright (c) 2026 Calypso Networks Association https://calypsonet.org/    *
#*                                                                            *
#* See the NOTICE file(s) distributed with this work for additional           *
#* information regarding copyright ownership.                                 *
#*                                                                            *
#* This program and the accompanying materials are made available under the   *
#* terms of the Eclipse Public License 2.0 which is available at              *
#* http://www.eclipse.org/legal/epl-2.0                                       *
#*                                                                            *
#* SPDX-License-Identifier: EPL-2.0                                           *
#******************************************************************************/

SET(LIBRARY_NAME keyplecardcalypsocryptopkicpplib)

SET(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -DKEYPLECARDCALYPSOCRYPTOPKI_EXPORT")

# Dependencies are supplied by Conan (requires) via CMakeDeps
FIND_PACKAGE(keypop-calypso-card-cpp-api REQUIRED CONFIG)
FIND_PACKAGE(keypop-calypso-crypto-asymmetric-cpp-api REQUIRED CONFIG)
FIND_PACKAGE(keyple-util-cpp-lib REQUIRED CONFIG)
FIND_PACKAGE(botan REQUIRED CONFIG)

ADD_LIBRARY(

    ${LIBRARY_NAME}

    ${LIBRARY_TYPE}

    ${CMAKE_CURRENT_SOURCE_DIR}/AsymmetricCryptoCardTransactionManagerAdapter.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/AsymmetricCryptoCardTransactionManagerFactoryAdapter.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/CalypsoCaCertificateParserAdapter.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/CalypsoCaCertificateV1Adapter.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/CalypsoCaCertificateV1Constants.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/CalypsoCardCertificateParserAdapter.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/CalypsoCardCertificateV1Adapter.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/CalypsoCardCertificateV1Constants.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/CardPublicKeyAdapter.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/CertificateUtils.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/PcaCertificateAdapter.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/PkiExtensionService.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/RsaPublicKey.cpp
)

# Botan is only used by the implementation files (never exposed through the
# public headers, which remain C++11 compliant). The library supports:
# - Botan 3 (default, maintained), which requires C++20: only this target is
#   then built as C++20,
# - Botan 2.19 (end-of-life, opt-in for legacy toolchains), which is C++11:
#   the whole project is then built as C++11.
IF(botan_VERSION VERSION_GREATER_EQUAL 3)
    SET(BOTAN_CXX_STANDARD 20)
ELSE()
    SET(BOTAN_CXX_STANDARD 11)
ENDIF()
MESSAGE(STATUS "Botan ${botan_VERSION}: building ${LIBRARY_NAME} as C++${BOTAN_CXX_STANDARD}")

SET_TARGET_PROPERTIES(

    ${LIBRARY_NAME}

    PROPERTIES

    CXX_STANDARD ${BOTAN_CXX_STANDARD}
    CXX_STANDARD_REQUIRED ON
)

TARGET_INCLUDE_DIRECTORIES(

    ${LIBRARY_NAME}

    PUBLIC

    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
)

TARGET_LINK_LIBRARIES(

    ${LIBRARY_NAME}

    PUBLIC

    Keypop::Calypso::Card
    Keypop::Calypso::Crypto::Asymmetric
    Keyple::Util

    PRIVATE

    botan::botan
)

ADD_LIBRARY(

    Keyple::Card::Calypso::Crypto::Pki

    ALIAS

    ${LIBRARY_NAME}
)

INSTALL(

    TARGETS ${LIBRARY_NAME}

    LIBRARY DESTINATION lib
    ARCHIVE DESTINATION lib
    RUNTIME DESTINATION bin
)

INSTALL(

    DIRECTORY ${PROJECT_SOURCE_DIR}/include/

    DESTINATION include
)
