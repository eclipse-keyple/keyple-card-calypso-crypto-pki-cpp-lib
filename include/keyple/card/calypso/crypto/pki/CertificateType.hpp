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

#include <ostream>

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

/**
 * Enumerates the supported types of CA and card certificates.
 *
 * <p>Currently only supports Legacy Calypso certificates.
 *
 * @since 0.2.0
 */
enum class CertificateType {
    /**
     * Represents the Legacy Calypso certificate type.
     *
     * @since 0.2.0
     */
    CALYPSO_LEGACY
};

/**
 *
 */
inline std::ostream&
operator<<(std::ostream& os, const CertificateType ct)
{
    switch (ct) {
    case CertificateType::CALYPSO_LEGACY:
        os << "CALYPSO_LEGACY";
        break;
    }

    return os;
}

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
