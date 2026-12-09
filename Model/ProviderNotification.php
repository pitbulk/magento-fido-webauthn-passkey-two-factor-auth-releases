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

use IAM\Passkey\Model\Config;
use Magento\Backend\App\Area\FrontNameResolver;
use Magento\Email\Model\BackendTemplate;
use Magento\Framework\Mail\Template\TransportBuilder;
use Magento\Framework\Translate\Inline\StateInterface;
use Magento\Store\Model\Store;
use Magento\User\Model\ResourceModel\User as UserResource;
use Magento\User\Model\UserFactory;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Emails an administrator when the passkey becomes, or stops being, their second factor.
 *
 * As for the passkeys themselves: whoever gets hold of a session should not change how the account is
 * protected without its owner hearing about it. The emails follow the notification settings of the
 * administrators of IAM_Passkey (Notify Administrators of Passkey Changes, Email Sender). A failed
 * email never blocks the change.
 */
class ProviderNotification
{
    /**
     * Why the provider was switched off: no passkey of the administrator can sign in any more.
     */
    public const REASON_NO_PASSKEY = 'no_passkey';

    /**
     * @var string why the next switch-off happens, set by the code that does it
     */
    private string $reason = '';

    /**
     * @param Config $config
     * @param TransportBuilder $transportBuilder
     * @param StateInterface $inlineTranslation
     * @param UserFactory $userFactory
     * @param UserResource $userResource
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly Config $config,
        private readonly TransportBuilder $transportBuilder,
        private readonly StateInterface $inlineTranslation,
        private readonly UserFactory $userFactory,
        private readonly UserResource $userResource,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Tells why the provider is about to be switched off, for the email.
     *
     * @param string $reason one of the REASON_* constants, or empty
     * @return void
     */
    public function setReason(string $reason): void
    {
        $this->reason = $reason;
    }

    /**
     * Reason told by setReason(), which is then forgotten.
     *
     * @return string
     */
    public function takeReason(): string
    {
        $reason = $this->reason;
        $this->reason = '';

        return $reason;
    }

    /**
     * Emails the administrator that the passkey is now their second factor.
     *
     * @param int $userId
     * @return void
     */
    public function notifyTurnedOn(int $userId): void
    {
        $this->send($userId, 'tfa_enabled_template', []);
    }

    /**
     * Emails the administrator that the passkey is no longer their second factor.
     *
     * @param int $userId
     * @param string $reason one of the REASON_* constants, or empty when it was reset
     * @return void
     */
    public function notifyTurnedOff(int $userId, string $reason): void
    {
        $this->send($userId, 'tfa_disabled_template', [
            'reason' => $reason === self::REASON_NO_PASSKEY
                ? (string)__('No passkey of the account can sign in any more: the last one was removed or expired.')
                : (string)__('It was reset by an administrator or on the command line.'),
        ]);
    }

    /**
     * Sends one of the emails, when notifications are on for administrators.
     *
     * @param int $userId
     * @param string $templateField field of the template in the settings of administrators
     * @param array $vars
     * @return void
     */
    private function send(int $userId, string $templateField, array $vars): void
    {
        try {
            if (!$this->config->isSetFlag(Config::GROUP_ADMIN, 'notify')) {
                return;
            }
            $user = $this->userFactory->create();
            $this->userResource->load($user, $userId);
            if (!$user->getId() || !$user->getEmail()) {
                return;
            }
            $this->transportBuilder
                ->setTemplateIdentifier($this->config->getValue(Config::GROUP_ADMIN, $templateField))
                ->setTemplateModel(BackendTemplate::class)
                ->setTemplateOptions(['area' => FrontNameResolver::AREA_CODE, 'store' => Store::DEFAULT_STORE_ID])
                ->setTemplateVars(['user_name' => (string)$user->getUserName()] + $vars)
                ->setFromByScope(
                    $this->config->getValue(Config::GROUP_ADMIN, 'email_identity'),
                    Store::DEFAULT_STORE_ID
                )
                ->addTo((string)$user->getEmail(), trim((string)$user->getName()));
            $this->inlineTranslation->suspend();
            try {
                $this->transportBuilder->getTransport()->sendMessage();
            } finally {
                $this->inlineTranslation->resume();
            }
        } catch (Throwable $exception) {
            $this->logger->error(
                'Passkey second factor notification not sent to admin:' . $userId . ': ' . $exception->getMessage()
            );
        }
    }
}
