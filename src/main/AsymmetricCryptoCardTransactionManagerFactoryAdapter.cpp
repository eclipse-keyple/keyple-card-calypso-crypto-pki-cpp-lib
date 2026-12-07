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

#include "keyple/card/calypso/crypto/pki/AsymmetricCryptoCardTransactionManagerFactoryAdapter.hpp"

#include <memory>

#include "keyple/card/calypso/crypto/pki/AsymmetricCryptoCardTransactionManagerAdapter.hpp"

namespace keyple {
namespace card {
namespace calypso {
namespace crypto {
namespace pki {

std::shared_ptr<AsymmetricCryptoCardTransactionManagerSpi>
AsymmetricCryptoCardTransactionManagerFactoryAdapter::
    createCardTransactionManager() const
{
    return std::make_shared<AsymmetricCryptoCardTransactionManagerAdapter>();
}

} /* namespace pki */
} /* namespace crypto */
} /* namespace calypso */
} /* namespace card */
} /* namespace keyple */
