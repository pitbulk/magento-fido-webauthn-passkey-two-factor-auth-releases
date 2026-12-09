<?php
/**
 * Passkey as a provider of Magento Two-Factor Authentication.
 *
 * @package     IAM_PasskeyTwoFactorAuth
 * @copyright   Copyright (c) 2026 IAM Digital Services SL (https://iamdigitalservices.com)
 * @license     Commercial
 */
declare(strict_types=1);

namespace IAM\PasskeyTwoFactorAuth\Model;

use IAM\Passkey\Model\CredentialRepository;
use IAM\Passkey\Model\Owner;
use IAM\Passkey\Model\PasskeyLifetime;
use Magento\TwoFactorAuth\Api\UserConfigManagerInterface;
use Magento\TwoFactorAuth\Model\AlertInterface;

/**
 * Switches the passkey provider off for an administrator who has no passkey that can sign in.
 *
 * Usable in every area (admin, command line, web API): it depends on nothing of the area.
 */
class ProviderReset
{
    /**
     * @param CredentialRepository $credentialRepository
     * @param PasskeyLifetime $lifetime
     * @param UserConfigManagerInterface $userConfigManager
     * @param AlertInterface $alert
     * @param ProviderNotification $notification
     */
    public function __construct(
        private readonly CredentialRepository $credentialRepository,
        private readonly PasskeyLifetime $lifetime,
        private readonly UserConfigManagerInterface $userConfigManager,
        private readonly AlertInterface $alert,
        private readonly ProviderNotification $notification
    ) {
    }

    /**
     * Switches the provider off when the administrator has no passkey left that can sign in.
     *
     * @param int $userId
     * @return bool whether the provider was switched off
     */
    public function resetIfNoPasskey(int $userId): bool
    {
        if (!$this->userConfigManager->isProviderConfigurationActive($userId, Engine::CODE)) {
            return false;
        }
        $owner = new Owner(Owner::TYPE_ADMIN, $userId, '', '');
        if ($this->lifetime->filterActive($this->credentialRepository->getListByOwner($owner)) !== []) {
            return false;
        }
        // The email tells the administrator why (NotifyProviderChange).
        $this->notification->setReason(ProviderNotification::REASON_NO_PASSKEY);
        $this->userConfigManager->resetProviderConfig($userId, Engine::CODE);
        $this->alert->event(
            'IAM_PasskeyTwoFactorAuth',
            'Passkey second factor switched off: no passkey left',
            AlertInterface::LEVEL_WARNING,
            (string)$userId
        );

        return true;
    }
}
