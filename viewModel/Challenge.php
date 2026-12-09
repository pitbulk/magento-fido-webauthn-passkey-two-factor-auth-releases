<?php
/**
 * Passkey as a provider of Magento Two-Factor Authentication.
 *
 * @package     IAM_PasskeyTwoFactorAuth
 * @copyright   Copyright (c) 2026 IAM Digital Services SL (https://iamdigitalservices.com)
 * @license     Commercial
 */
declare(strict_types=1);

namespace IAM\PasskeyTwoFactorAuth\ViewModel;

use IAM\PasskeyTwoFactorAuth\Model\PasskeyFactor;
use Magento\Backend\Model\Auth\Session;
use Magento\Backend\Model\UrlInterface;
use Magento\Framework\Serialize\Serializer\JsonHexTag;
use Magento\Framework\View\Element\Block\ArgumentInterface;

/**
 * The set-up and challenge pages of the passkey second factor.
 */
class Challenge implements ArgumentInterface
{
    /**
     * @param UrlInterface $url
     * @param Session $session
     * @param PasskeyFactor $passkeyFactor
     * @param JsonHexTag $serializer
     * @param string $step "configure" or "auth"
     */
    public function __construct(
        private readonly UrlInterface $url,
        private readonly Session $session,
        private readonly PasskeyFactor $passkeyFactor,
        private readonly JsonHexTag $serializer,
        private readonly string $step = 'auth'
    ) {
    }

    /**
     * Whether this is the set-up page.
     *
     * @return bool
     */
    public function isSetup(): bool
    {
        return $this->step === 'configure';
    }

    /**
     * Whether the administrator already has a passkey (set-up page: it is used rather than created).
     *
     * @return bool
     */
    public function hasPasskey(): bool
    {
        $user = $this->session->getUser();

        return $user && $this->passkeyFactor->hasPasskey($user);
    }

    /**
     * Configuration of the script of the page.
     *
     * @return string
     */
    public function getJsConfig(): string
    {
        $prefix = $this->isSetup() ? 'iam_passkey/tfa/configure' : 'iam_passkey/tfa/auth';

        return $this->serializer->serialize([
            'optionsUrl' => $this->url->getUrl($prefix . 'options'),
            'verifyUrl' => $this->url->getUrl($prefix . 'post'),
            'messages' => [
                'unsupported' => (string)__('This browser cannot use passkeys.'),
                'cancelled' => (string)__('The passkey was not used. Try again, or choose another method.'),
                'failed' => (string)__('The passkey could not be checked. Please try again.'),
            ],
        ]);
    }
}
