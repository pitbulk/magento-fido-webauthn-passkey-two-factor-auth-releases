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

use IAM\Passkey\Model\Owner;
use IAM\PasskeyTwoFactorAuth\Model\Engine;
use Magento\Framework\DataObject;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Magento\TwoFactorAuth\Api\TfaInterface;
use Magento\TwoFactorAuth\Api\UserConfigManagerInterface;

/**
 * Refuses the reset of passkeys by email ("Lost your passkey?") of an administrator whose only second
 * factor is the passkey.
 *
 * The reset removes the passkeys, which switches the provider off: Magento would then let whoever has
 * the password and the mailbox set up a second factor of their own. Magento never lets an active second
 * factor be reset by email; another administrator (admin user form, security:tfa:reset) or the
 * revocation of the passkeys in Administrator Passkeys does it. An administrator with another active
 * provider keeps it, and the reset goes ahead.
 */
class RefuseResetOfSecondFactor implements ObserverInterface
{
    /**
     * @param UserConfigManagerInterface $userConfigManager
     * @param TfaInterface $tfa
     */
    public function __construct(
        private readonly UserConfigManagerInterface $userConfigManager,
        private readonly TfaInterface $tfa
    ) {
    }

    /**
     * @inheritDoc
     */
    public function execute(Observer $observer): void
    {
        $owner = $observer->getEvent()->getData('owner');
        $result = $observer->getEvent()->getData('result');
        if (!$owner instanceof Owner || !$result instanceof DataObject || $owner->getType() !== Owner::TYPE_ADMIN
            || !$this->userConfigManager->isProviderConfigurationActive($owner->getId(), Engine::CODE)
        ) {
            return;
        }
        foreach ($this->tfa->getUserProviders($owner->getId()) as $provider) {
            if ($provider->getCode() !== Engine::CODE && $provider->isActive($owner->getId())) {
                return;
            }
        }
        $result->setData(
            'refusal',
            'Your passkey is also the second factor of your account, which an email cannot remove. Ask another'
            . ' administrator to revoke your passkeys or to reset your two-factor authentication.'
        );
    }
}
