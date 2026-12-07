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

/*
 * Private header (not installed): compatibility layer between Botan 2 and
 * Botan 3.
 *
 * The library only relies on Botan primitives available in both major
 * versions (big integer arithmetic, SHA-256, ECDSA verification), so that it
 * can be built:
 * - with Botan 3 (default, maintained, requires a C++20 compiler),
 * - with Botan 2.19 (end-of-life, but fully C++11) for legacy toolchains.
 *
 * Note: the ISO/IEC 9796-2 signature scheme is deliberately NOT delegated to
 * Botan (see CertificateUtils.cpp).
 */

#pragma once

#include <cstdint>
#include <vector>

#include "botan/bigint.h"
#include "botan/build.h"

#if !defined(BOTAN_VERSION_MAJOR)
// cppcheck-suppress preprocessorErrorDirective
#error "Unable to determine the Botan version"
#elif BOTAN_VERSION_MAJOR == 2
#if BOTAN_VERSION_MINOR < 19
// cppcheck-suppress preprocessorErrorDirective
#error "Botan 2.19 or later is required"
#endif
#elif BOTAN_VERSION_MAJOR == 3
#if BOTAN_VERSION_MINOR < 6
// cppcheck-suppress preprocessorErrorDirective
#error "Botan 3.6 or later is required (EC_AffinePoint API)"
#endif
#else
// cppcheck-suppress preprocessorErrorDirective
#error "Unsupported Botan major version"
#endif

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {
namespace botancompat {

/**
 * Creates a big integer from an unsigned big-endian byte array.
 */
inline Botan::BigInt
toBigInt(const std::vector<uint8_t>& bytes)
{
    return Botan::BigInt(bytes.data(), bytes.size());
}

/**
 * Encodes a big integer as an unsigned big-endian byte array of the provided
 * length (left-padded with zeros).
 *
 * <p>The value must fit in the provided length.
 */
inline std::vector<uint8_t>
toBytes(const Botan::BigInt& value, const size_t length)
{
#if BOTAN_VERSION_MAJOR >= 3
    return value.serialize<std::vector<uint8_t>>(length);
#else
    const Botan::secure_vector<uint8_t> bytes
        = Botan::BigInt::encode_1363(value, length);
    return std::vector<uint8_t>(bytes.begin(), bytes.end());
#endif
}

} /* namespace botancompat */
} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
