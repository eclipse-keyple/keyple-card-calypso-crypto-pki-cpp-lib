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

#include "keyple/card/calypso/crypto/pki/KeypleCardCalypsoCryptoPkiExport.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

/**
 * Constants for Calypso CA certificate version 1.
 *
 * @since 0.1.0
 */
class KEYPLECARDCALYPSOCRYPTOPKI_API CalypsoCaCertificateV1Constants final {
public:
    static const uint8_t TYPE;
    static const uint8_t VERSION;

    static const int RAW_DATA_SIZE;

    static const int TYPE_SIZE;
    static const int VERSION_SIZE;
    static const int KEY_REFERENCE_SIZE;
    static const int VALIDITY_DATE_SIZE;
    static const int RFU1_SIZE;
    static const int RIGHTS_SIZE;
    static const int SCOPE_SIZE;
    static const int AID_SIZE_MIN;
    static const int AID_SIZE_MAX;
    static const int OPERATING_MODE_SIZE;
    static const int RFU2_SIZE;
    static const int PUBLIC_KEY_HEADER_SIZE;

    static const int RECOVERED_DATA_SIZE;

    static const int ISSUER_KEY_REFERENCE_OFFSET;
    static const int TARGET_KEY_REFERENCE_OFFSET;

    static const int RSA_KEY_SIZE;

private:
    CalypsoCaCertificateV1Constants() = delete;
};

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
