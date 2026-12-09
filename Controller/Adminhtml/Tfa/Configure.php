<?php
/**
 * Passkey as a provider of Magento Two-Factor Authentication.
 *
 * @package     IAM_PasskeyTwoFactorAuth
 * @copyright   Copyright (c) 2026 IAM Digital Services SL (https://iamdigitalservices.com)
 * @license     Commercial
 */
declare(strict_types=1);

namespace IAM\PasskeyTwoFactorAuth\Controller\Adminhtml\Tfa;

use IAM\PasskeyTwoFactorAuth\Model\Engine;
use Magento\Backend\App\Action\Context;
use Magento\Backend\Model\Auth\Session;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\View\Result\PageFactory;
use Magento\TwoFactorAuth\Controller\Adminhtml\AbstractConfigureAction;
use Magento\TwoFactorAuth\Model\Tfa;
use Magento\TwoFactorAuth\Model\UserConfig\HtmlAreaTokenVerifier;

/**
 * Set-up page of the passkey as second factor, reached with the link of Magento Two-Factor Authentication.
 */
class Configure extends AbstractConfigureAction implements HttpGetActionInterface
{
    /**
     * @param Context $context
     * @param HtmlAreaTokenVerifier $tokenVerifier
     * @param Tfa $tfa
     * @param Session $session
     * @param PageFactory $pageFactory
     */
    public function __construct(
        Context $context,
        HtmlAreaTokenVerifier $tokenVerifier,
        protected readonly Tfa $tfa,
        protected readonly Session $session,
        private readonly PageFactory $pageFactory
    ) {
        parent::__construct($context, $tokenVerifier);
    }

    /**
     * @inheritDoc
     */
    public function execute()
    {
        return $this->pageFactory->create();
    }

    /**
     * @inheritDoc
     */
    protected function _isAllowed()
    {
        $user = $this->session->getUser();

        return parent::_isAllowed()
            && $user
            && $this->tfa->getProviderIsAllowed((int)$user->getId(), Engine::CODE)
            && !$this->tfa->getProvider(Engine::CODE)->isActive((int)$user->getId());
    }
}
