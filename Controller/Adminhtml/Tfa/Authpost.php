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

use IAM\PasskeyTwoFactorAuth\Model\Http\RequestParams;
use IAM\PasskeyTwoFactorAuth\Model\PasskeyFactor;
use Magento\Backend\App\Action\Context;
use Magento\Backend\Model\Auth\Session;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\JsonFactory;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\View\Result\PageFactory;
use Magento\TwoFactorAuth\Model\Tfa;

/**
 * Checks the answer of the challenge and grants the sign-in.
 */
class Authpost extends Auth implements HttpPostActionInterface
{
    private const MAX_RESPONSE_SIZE = 65536;

    /**
     * @param Context $context
     * @param Tfa $tfa
     * @param Session $session
     * @param PageFactory $pageFactory
     * @param JsonFactory $jsonFactory
     * @param PasskeyFactor $passkeyFactor
     * @param RequestParams $requestParams
     */
    public function __construct(
        Context $context,
        Tfa $tfa,
        Session $session,
        PageFactory $pageFactory,
        private readonly JsonFactory $jsonFactory,
        private readonly PasskeyFactor $passkeyFactor,
        private readonly RequestParams $requestParams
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
        $response = $this->requestParams->getString($this->getRequest(), 'credential');
        // A credential that is not a string (credential[]=...) goes to the challenge as an empty answer:
        // refused, logged and counted as a failed attempt, as any other malformed answer.
        $malformed = $this->requestParams->isMalformed($this->getRequest(), 'credential');
        if (!$malformed && ($response === '' || strlen($response) > self::MAX_RESPONSE_SIZE)) {
            return $result->setData(['success' => false, 'message' => (string)__('Please try again.')]);
        }
        try {
            $this->passkeyFactor->answerChallenge($this->session->getUser(), $response);
        } catch (LocalizedException $exception) {
            return $result->setData(['success' => false, 'message' => $exception->getMessage()]);
        }

        return $result->setData(['success' => true, 'redirect' => $this->getUrl('admin/dashboard/index')]);
    }
}
