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

#include "keyple/card/calypso/crypto/pki/CalypsoCaCertificateV1Constants.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

const uint8_t CalypsoCaCertificateV1Constants::TYPE = 0x90;
const uint8_t CalypsoCaCertificateV1Constants::VERSION = 1;

const int CalypsoCaCertificateV1Constants::RAW_DATA_SIZE = 384;

const int CalypsoCaCertificateV1Constants::TYPE_SIZE = 1;
const int CalypsoCaCertificateV1Constants::VERSION_SIZE = 1;
const int CalypsoCaCertificateV1Constants::KEY_REFERENCE_SIZE = 29;
const int CalypsoCaCertificateV1Constants::VALIDITY_DATE_SIZE = 4;
const int CalypsoCaCertificateV1Constants::RFU1_SIZE = 4;
const int CalypsoCaCertificateV1Constants::RIGHTS_SIZE = 1;
const int CalypsoCaCertificateV1Constants::SCOPE_SIZE = 1;
const int CalypsoCaCertificateV1Constants::AID_SIZE_MIN = 5;
const int CalypsoCaCertificateV1Constants::AID_SIZE_MAX = 16;
const int CalypsoCaCertificateV1Constants::OPERATING_MODE_SIZE = 1;
const int CalypsoCaCertificateV1Constants::RFU2_SIZE = 2;
const int CalypsoCaCertificateV1Constants::PUBLIC_KEY_HEADER_SIZE = 34;

const int CalypsoCaCertificateV1Constants::RECOVERED_DATA_SIZE = 222;

const int CalypsoCaCertificateV1Constants::ISSUER_KEY_REFERENCE_OFFSET = 2;
const int CalypsoCaCertificateV1Constants::TARGET_KEY_REFERENCE_OFFSET
    = ISSUER_KEY_REFERENCE_OFFSET + KEY_REFERENCE_SIZE;

const int CalypsoCaCertificateV1Constants::RSA_KEY_SIZE = 256;

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
