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

use IAM\Passkey\Model\Admin\AdobeIms;
use IAM\Passkey\Model\Config;
use Magento\Framework\DataObject;
use Magento\TwoFactorAuth\Api\EngineInterface;
use Magento\User\Api\Data\UserInterface;

/**
 * The passkey provider of Magento Two-Factor Authentication.
 *
 * It is available while passkey sign-in for administrators is on (IAM_Passkey). The ceremonies run
 * in the pages of this module; the web API of Magento Two-Factor Authentication has endpoints only for
 * its own providers, none for this one.
 */
class Engine implements EngineInterface
{
    public const CODE = 'iam_passkey';

    /**
     * @param Config $config
     * @param AdobeIms $adobeIms
     */
    public function __construct(
        private readonly Config $config,
        private readonly AdobeIms $adobeIms
    ) {
    }

    /**
     * @inheritDoc
     */
    public function isEnabled(): bool
    {
        return $this->config->isSetFlag(Config::GROUP_ADMIN, 'enabled') && !$this->adobeIms->isActive();
    }

    /**
     * The web API answers no passkey: the challenge of a passkey needs a browser.
     *
     * @param UserInterface $user
     * @param DataObject $request
     * @return bool
     * @SuppressWarnings(PHPMD.UnusedFormalParameter)
     */
    public function verify(UserInterface $user, DataObject $request): bool
    {
        return false;
    }
}
