/******************************************************************************
 * Copyright (c) 2026 Calypso Networks Association https://calypsonet.org/    *
 *                                                                            *
 * This program and the accompanying materials are made available under the   *
 * terms of the MIT License which is available at                             *
 * https://opensource.org/licenses/MIT.                                       *
 *                                                                            *
 * SPDX-License-Identifier: MIT                                               *
 ******************************************************************************/

#pragma once

#include "keyple/card/calypso/crypto/pki/PkiExtensionService.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

/**
 * Gives access to the private state of the PkiExtensionService singleton, in
 * order to test both test and production contexts in the same process.
 */
class PkiExtensionServiceTestHelper {
public:
    static void
    reset(const bool isTestMode)
    {
        const auto service = PkiExtensionService::getInstance();
        service->mIsTestMode = isTestMode;
        service->mIsTestModeConfigurable = true;
    }
};

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
