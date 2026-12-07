/******************************************************************************
 * Copyright (c) 2026 Calypso Networks Association https://calypsonet.org/    *
 *                                                                            *
 * See the NOTICE file(s) distributed with this work for additional           *
 * information regarding copyright ownership.                                 *
 *                                                                            *
 * This program and the accompanying materials are made available under the   *
 * terms of the Eclipse Public License 2.0 which is available at              *
 * http://www.eclipse.org/legal/epl-2.0                                       *
 *                                                                            *
 * SPDX-License-Identifier: EPL-2.0                                           *
 ******************************************************************************/

#include <iostream>

#include "keyple/card/calypso/crypto/pki/PkiExtensionService.hpp"

int
main()
{
    /* Calls into the actual compiled library (not just a header), proving
     * the binary resolved and linked correctly through Conan/CMake. The
     * consumer is built as C++11, proving the public headers don't require
     * the C++20 standard used internally by Botan. */
    const auto service = keyple::card::calypso::crypto::pki::
        PkiExtensionService::getInstance();
    const auto factory
        = service != nullptr
              ? service->createAsymmetricCryptoCardTransactionManagerFactory()
              : nullptr;

    std::cout << "Keyple::Card::Calypso::Crypto::Pki package resolved "
                 "and linked correctly ("
              << (factory != nullptr ? "factory obtained"
                                     : "factory unavailable")
              << ")" << std::endl;
    return factory != nullptr ? 0 : 1;
}
