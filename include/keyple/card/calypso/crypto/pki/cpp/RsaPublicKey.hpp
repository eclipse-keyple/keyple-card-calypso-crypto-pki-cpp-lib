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

#pragma once

#include <cstdint>
#include <vector>

#include "keyple/card/calypso/crypto/pki/KeypleCardCalypsoCryptoPkiExport.hpp"
#include "keypop/calypso/crypto/asymmetric/certificate/spi/cpp/PublicKey.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {
namespace cpp {

using keypop::calypso::crypto::asymmetric::certificate::spi::cpp::PublicKey;

/**
 * RSA public key, defined by its modulus and its public exponent.
 *
 * <p>C++ specific: this class is the counterpart of the Java
 * <code>java.security.interfaces.RSAPublicKey</code> interface used by the
 * Java implementation of this library. It is a plain value holder, without
 * any dependency on a particular cryptographic library.
 *
 * @since 0.2.4
 */
class KEYPLECARDCALYPSOCRYPTOPKI_API RsaPublicKey final : public PublicKey {
public:
    /**
     * Creates an RSA public key from its components.
     *
     * @param modulus The modulus, as an unsigned big-endian byte array.
     * @param publicExponent The public exponent, as an unsigned big-endian
     * byte array.
     * @since 0.2.4
     */
    RsaPublicKey(
        const std::vector<uint8_t>& modulus,
        const std::vector<uint8_t>& publicExponent);

    /**
     * Returns the modulus.
     *
     * @return An unsigned big-endian byte array.
     * @since 0.2.4
     */
    const std::vector<uint8_t>& getModulus() const;

    /**
     * Returns the public exponent.
     *
     * @return An unsigned big-endian byte array.
     * @since 0.2.4
     */
    const std::vector<uint8_t>& getPublicExponent() const;

private:
    const std::vector<uint8_t> mModulus;
    const std::vector<uint8_t> mPublicExponent;
};

} /* namespace cpp */
} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
