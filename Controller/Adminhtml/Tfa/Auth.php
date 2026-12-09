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
use Magento\TwoFactorAuth\Controller\Adminhtml\AbstractAction;
use Magento\TwoFactorAuth\Model\Tfa;

/**
 * Challenge page after the password: "Use your passkey".
 */
class Auth extends AbstractAction implements HttpGetActionInterface
{
    /**
     * @param Context $context
     * @param Tfa $tfa
     * @param Session $session
     * @param PageFactory $pageFactory
     */
    public function __construct(
        Context $context,
        protected readonly Tfa $tfa,
        protected readonly Session $session,
        private readonly PageFactory $pageFactory
    ) {
        parent::__construct($context);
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

        return $user
            && $this->tfa->getProviderIsAllowed((int)$user->getId(), Engine::CODE)
            && $this->tfa->getProvider(Engine::CODE)->isActive((int)$user->getId());
    }
}
