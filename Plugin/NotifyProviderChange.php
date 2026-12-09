<?php
/**
 * Passkey as a provider of Magento Two-Factor Authentication.
 *
 * @package     IAM_PasskeyTwoFactorAuth
 * @copyright   Copyright (c) 2026 IAM Digital Services SL (https://iamdigitalservices.com)
 * @license     Commercial
 */
declare(strict_types=1);

namespace IAM\PasskeyTwoFactorAuth\Plugin;

use IAM\Passkey\Model\Activity\ActivityLog;
use IAM\Passkey\Model\Activity\Actor;
use IAM\PasskeyTwoFactorAuth\Model\Engine;
use IAM\PasskeyTwoFactorAuth\Model\ProviderNotification;
use Magento\TwoFactorAuth\Api\UserConfigManagerInterface;

/**
 * Tells the administrator when the passkey becomes, or stops being, their second factor, and writes it
 * to the passkey activity log of IAM_Passkey.
 *
 * Every change of the configuration of a provider goes through setProviderConfig(): the set-up of this
 * module, the reset of Magento (admin user form, security:tfa:reset) and the switch-off of this module
 * when no passkey is left. Only a change of the active state of the passkey provider is told.
 */
class NotifyProviderChange
{
    /**
     * @param ProviderNotification $notification
     * @param ActivityLog $activityLog
     * @param Actor $actor
     */
    public function __construct(
        private readonly ProviderNotification $notification,
        private readonly ActivityLog $activityLog,
        private readonly Actor $actor
    ) {
    }

    /**
     * Compares the state of the passkey provider before and after the change.
     *
     * @param UserConfigManagerInterface $subject
     * @param callable $proceed
     * @param int $userId
     * @param string $providerCode
     * @param array|null $config
     * @return bool
     */
    public function aroundSetProviderConfig(
        UserConfigManagerInterface $subject,
        callable $proceed,
        int $userId,
        string $providerCode,
        ?array $config = null
    ): bool {
        if ($providerCode !== Engine::CODE) {
            return $proceed($userId, $providerCode, $config);
        }
        $wasActive = $subject->isProviderConfigurationActive($userId, $providerCode);
        $result = $proceed($userId, $providerCode, $config);
        $isActive = $subject->isProviderConfigurationActive($userId, $providerCode);
        $reason = $this->notification->takeReason();
        if (!$wasActive && $isActive) {
            $this->notification->notifyTurnedOn($userId);
            $this->log(ActivityLog::EVENT_SECOND_FACTOR_ON, $userId, '');
        } elseif ($wasActive && !$isActive) {
            $this->notification->notifyTurnedOff($userId, $reason);
            $this->log(
                ActivityLog::EVENT_SECOND_FACTOR_OFF,
                $userId,
                $reason === ProviderNotification::REASON_NO_PASSKEY
                    ? 'No passkey of the account can sign in any more.'
                    : 'Reset by an administrator or on the command line.'
            );
        }

        return $result;
    }

    /**
     * Writes the change to the activity log.
     *
     * @param string $event
     * @param int $userId
     * @param string $detail
     * @return void
     */
    private function log(string $event, int $userId, string $detail): void
    {
        $this->activityLog->add(ActivityLog::CATEGORY_REGISTRATION, $event, [
            'area' => ActivityLog::AREA_ADMIN,
            'account_id' => $userId,
            'target' => (string)__('Passkey second factor'),
            'detail' => $detail,
        ] + $this->actor->current());
    }
}
