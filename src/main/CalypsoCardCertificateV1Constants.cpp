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

#include "keyple/card/calypso/crypto/pki/CalypsoCardCertificateV1Constants.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

const std::uint8_t CalypsoCardCertificateV1Constants::TYPE = 0x91;
const std::uint8_t CalypsoCardCertificateV1Constants::VERSION = 1;

const int CalypsoCardCertificateV1Constants::RAW_DATA_SIZE = 316;

const int CalypsoCardCertificateV1Constants::TYPE_SIZE = 1;
const int CalypsoCardCertificateV1Constants::VERSION_SIZE = 1;
const int CalypsoCardCertificateV1Constants::KEY_REFERENCE_SIZE = 29;
const int CalypsoCardCertificateV1Constants::AID_SIZE_MIN = 5;
const int CalypsoCardCertificateV1Constants::AID_SIZE_MAX = 16;
const int CalypsoCardCertificateV1Constants::CARD_SERIAL_NUMBER_SIZE = 8;
const int CalypsoCardCertificateV1Constants::INDEX_SIZE = 4;

const int CalypsoCardCertificateV1Constants::RECOVERED_DATA_SIZE = 222;

const int CalypsoCardCertificateV1Constants::VALIDITY_DATE_SIZE = 4;
const int CalypsoCardCertificateV1Constants::RIGHTS_SIZE = 1;
const int CalypsoCardCertificateV1Constants::CARD_INFO_SIZE = 7;
const int CalypsoCardCertificateV1Constants::RFU_SIZE = 18;
const int CalypsoCardCertificateV1Constants::ECC_PUBLIC_KEY_SIZE = 64;

const int CalypsoCardCertificateV1Constants::ISSUER_KEY_REFERENCE_OFFSET = 2;

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
