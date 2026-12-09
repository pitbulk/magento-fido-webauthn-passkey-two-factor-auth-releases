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

use IAM\PasskeyTwoFactorAuth\Model\PasskeyFactor;
use Magento\Backend\App\Action\Context;
use Magento\Backend\Model\Auth\Session;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\JsonFactory;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\View\Result\PageFactory;
use Magento\TwoFactorAuth\Model\Tfa;

/**
 * Options of the challenge: the passkeys of the administrator.
 */
class Authoptions extends Auth implements HttpPostActionInterface
{
    /**
     * @param Context $context
     * @param Tfa $tfa
     * @param Session $session
     * @param PageFactory $pageFactory
     * @param JsonFactory $jsonFactory
     * @param PasskeyFactor $passkeyFactor
     */
    public function __construct(
        Context $context,
        Tfa $tfa,
        Session $session,
        PageFactory $pageFactory,
        private readonly JsonFactory $jsonFactory,
        private readonly PasskeyFactor $passkeyFactor
    ) {
        parent::__construct($context, $tfa, $session, $pageFactory);
    }

    /**
     * @inheritDoc
     */
    public function execute()
    {
        $result = $this->jsonFactory->create();
        // The page this action extends answers GET: this one only takes a POST, with its form key.
        if (!$this->getRequest()->isPost()) {
            return $result->setHttpResponseCode(405)->setData(['success' => false]);
        }
        try {
            $options = $this->passkeyFactor->getChallengeOptions($this->session->getUser());

            return $result->setJsonData('{"success":true,"options":' . $options . '}');
        } catch (LocalizedException $exception) {
            return $result->setData(['success' => false, 'message' => $exception->getMessage()]);
        }
    }
}
