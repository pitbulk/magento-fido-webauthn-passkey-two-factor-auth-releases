<?php
/**
 * Passkey as a provider of Magento Two-Factor Authentication.
 *
 * @package     IAM_PasskeyTwoFactorAuth
 * @copyright   Copyright (c) 2026 IAM Digital Services SL (https://iamdigitalservices.com)
 * @license     Commercial
 */
declare(strict_types=1);

namespace IAM\PasskeyTwoFactorAuth\Observer;

use IAM\Passkey\Model\Credential;
use IAM\Passkey\Model\Owner;
use IAM\PasskeyTwoFactorAuth\Model\ProviderReset;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;

/**
 * An administrator whose last usable passkey was removed no longer has the passkey as second factor.
 *
 * Otherwise the challenge could never be answered, and only security:tfa:reset would let the
 * administrator in. With the provider switched off, Magento asks for a second factor to be set up
 * again, with its own identity verification by email.
 */
class ResetProviderWithoutPasskey implements ObserverInterface
{
    /**
     * @param ProviderReset $providerReset
     */
    public function __construct(
        private readonly ProviderReset $providerReset
    ) {
    }

    /**
     * @inheritDoc
     */
    public function execute(Observer $observer): void
    {
        $credential = $observer->getEvent()->getData('credential');
        if ($credential instanceof Credential && $credential->getOwnerType() === Owner::TYPE_ADMIN) {
            $this->providerReset->resetIfNoPasskey($credential->getOwnerId());
        }
    }
}
