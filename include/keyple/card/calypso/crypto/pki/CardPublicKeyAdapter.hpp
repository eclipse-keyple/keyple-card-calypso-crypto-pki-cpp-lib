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
#include "keypop/calypso/crypto/asymmetric/certificate/spi/CardPublicKeySpi.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

using keypop::calypso::crypto::asymmetric::certificate::spi::CardPublicKeySpi;

/**
 * Adapter of CardPublicKeySpi.
 *
 * @since 0.1.0
 */
class KEYPLECARDCALYPSOCRYPTOPKI_API CardPublicKeyAdapter final
: public CardPublicKeySpi {
public:
    /**
     * Constructor.
     *
     * @param publicKeyRawValue A 64-byte byte array containing the ECC public
     * key.
     * @since 0.1.0
     */
    explicit CardPublicKeyAdapter(
        const std::vector<std::uint8_t>& publicKeyRawValue);

    /**
     * {@inheritDoc}
     *
     * @since 0.1.0
     */
    const std::vector<std::uint8_t>& getRawValue() const override;

private:
    const std::vector<std::uint8_t> mPublicKeyRawValue;
};

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
