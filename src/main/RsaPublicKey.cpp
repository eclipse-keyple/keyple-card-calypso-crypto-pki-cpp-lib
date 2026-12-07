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

#include "keyple/card/calypso/crypto/pki/cpp/RsaPublicKey.hpp"

#include <vector>

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {
namespace cpp {

RsaPublicKey::RsaPublicKey(
    const std::vector<std::uint8_t>& modulus,
    const std::vector<std::uint8_t>& publicExponent)
: mModulus(modulus)
, mPublicExponent(publicExponent)
{
}

const std::vector<std::uint8_t>&
RsaPublicKey::getModulus() const
{
    return mModulus;
}

const std::vector<std::uint8_t>&
RsaPublicKey::getPublicExponent() const
{
    return mPublicExponent;
}

} /* namespace cpp */
} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
