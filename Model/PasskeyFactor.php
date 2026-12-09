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

use IAM\Passkey\Model\Activity\ActivityLog;
use IAM\Passkey\Model\Activity\Actor;
use IAM\Passkey\Model\Authentication;
use IAM\Passkey\Model\AuthenticationResult;
use IAM\Passkey\Model\CredentialRepository;
use IAM\Passkey\Model\Exception\PasskeyException;
use IAM\Passkey\Model\Login\AdminLogin;
use IAM\Passkey\Model\Owner;
use IAM\Passkey\Model\PasskeyLifetime;
use IAM\Passkey\Model\Registration;
use Magento\Backend\Model\Auth\Session;
use Magento\Framework\Exception\LocalizedException;
use Magento\TwoFactorAuth\Api\TfaSessionInterface;
use Magento\TwoFactorAuth\Api\UserConfigManagerInterface;
use Magento\TwoFactorAuth\Model\AlertInterface;
use Magento\User\Model\User;
use Webauthn\AuthenticatorSelectionCriteria;

/**
 * The passkey as second factor: setting it up, and answering the challenge after the password.
 *
 * It uses the passkeys of IAM_Passkey (System > Permissions > My Passkeys): an administrator who
 * already has one sets the provider up by using it; one who has none adds it then.
 */
class PasskeyFactor
{
    public const MODE_CREATE = 'create';
    public const MODE_USE = 'use';

    /**
     * @param CredentialRepository $credentialRepository
     * @param PasskeyLifetime $lifetime
     * @param Authentication $authentication
     * @param Registration $registration
     * @param UserConfigManagerInterface $userConfigManager
     * @param TfaSessionInterface $tfaSession
     * @param AlertInterface $alert
     * @param Session $authSession
     * @param ProviderReset $providerReset
     * @param ActivityLog $activityLog
     * @param Actor $actor
     */
    public function __construct(
        private readonly CredentialRepository $credentialRepository,
        private readonly PasskeyLifetime $lifetime,
        private readonly Authentication $authentication,
        private readonly Registration $registration,
        private readonly UserConfigManagerInterface $userConfigManager,
        private readonly TfaSessionInterface $tfaSession,
        private readonly AlertInterface $alert,
        private readonly Session $authSession,
        private readonly ProviderReset $providerReset,
        private readonly ActivityLog $activityLog,
        private readonly Actor $actor
    ) {
    }

    /**
     * Whether the administrator has a passkey that can sign in.
     *
     * @param User $user
     * @return bool
     */
    public function hasPasskey(User $user): bool
    {
        return $this->lifetime->filterActive($this->credentialRepository->getListByOwner($this->owner($user))) !== [];
    }

    /**
     * Options of the set-up: to use a passkey the administrator has, or to create one.
     *
     * @param User $user
     * @return array{mode: string, options: string}
     * @throws LocalizedException
     */
    public function getSetupOptions(User $user): array
    {
        if ($this->hasPasskey($user)) {
            return ['mode' => self::MODE_USE, 'options' => $this->getChallengeOptions($user)];
        }

        return [
            'mode' => self::MODE_CREATE,
            'options' => $this->registration->createOptions($this->owner($user)),
        ];
    }

    /**
     * Completes the set-up: the provider is active and the current sign-in is granted.
     *
     * @param User $user
     * @param string $mode one of the MODE_* constants
     * @param string $response PublicKeyCredential as JSON
     * @return void
     * @throws LocalizedException
     */
    public function completeSetup(User $user, string $mode, string $response): void
    {
        if ($mode === self::MODE_CREATE && !$this->hasPasskey($user)) {
            $this->registration->verify($this->owner($user), $response, (string)__('Two-factor passkey'));
        } else {
            $this->assertOwnPasskey($user, $response);
        }
        $userId = (int)$user->getId();
        $this->userConfigManager->setProviderConfig($userId, Engine::CODE, ['configured_at' => time()]);
        $this->userConfigManager->activateProviderConfiguration($userId, Engine::CODE);
        $this->tfaSession->grantAccess();
        $this->alert->event(
            'IAM_PasskeyTwoFactorAuth',
            'Passkey set up as second factor',
            AlertInterface::LEVEL_INFO,
            (string)$user->getUserName()
        );
    }

    /**
     * Options of the challenge after the password: the passkeys of the administrator.
     *
     * @param User $user
     * @return string
     * @throws LocalizedException
     */
    public function getChallengeOptions(User $user): string
    {
        if ($this->providerReset->resetIfNoPasskey((int)$user->getId())) {
            throw new PasskeyException(
                __('You have no passkey left to confirm your sign-in. Sign in again to set up a second factor.')
            );
        }
        $signInPasskey = $this->getSignInPasskeyId();
        try {
            // User verification is always required for the second factor, whatever the general
            // "User Verification" setting is: a passkey that is only present (not confirmed with a
            // fingerprint, face or PIN) must not answer the challenge after the password.
            return $this->authentication->createOptionsForOwner(
                $this->owner($user),
                $signInPasskey ? [$signInPasskey] : [],
                AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED
            );
        } catch (PasskeyException $exception) {
            if ($signInPasskey) {
                throw new PasskeyException($this->sameFactorRefusal());
            }
            throw $exception;
        }
    }

    /**
     * Answers the challenge: the sign-in is granted.
     *
     * @param User $user
     * @param string $response PublicKeyCredential as JSON
     * @return void
     * @throws LocalizedException
     */
    public function answerChallenge(User $user, string $response): void
    {
        $result = $this->assertOwnPasskey($user, $response);
        $this->tfaSession->grantAccess();
        $this->activityLog->add(
            ActivityLog::CATEGORY_ACTIVITY,
            ActivityLog::EVENT_SECOND_FACTOR_PASSED,
            ['credential' => $result->getCredential()]
            + $this->actor->owner(Owner::TYPE_ADMIN, (int)$user->getId(), (string)$user->getUserName())
        );
    }

    /**
     * Checks a passkey answer, which must come from a passkey of the administrator.
     *
     * @param User $user
     * @param string $response
     * @return AuthenticationResult
     * @throws LocalizedException
     */
    private function assertOwnPasskey(User $user, string $response): AuthenticationResult
    {
        try {
            // Failures count for this administrator, not for the address: others cannot block it.
            $result = $this->authentication->verify(
                $response,
                'tfa:' . (int)$user->getId(),
                Authentication::PURPOSE_SECOND_FACTOR
            );
            if (!$result->getCredential()->isOwnedBy($this->owner($user))) {
                throw (new PasskeyException(__('This passkey belongs to another account.')))
                    ->setReason('passkey of another account');
            }
            // The second factor must be a passkey the user verified, whatever the general setting:
            // the options asked for it, and an answer that was not user-verified is refused here too.
            if (!$result->isUserVerified()) {
                throw (new PasskeyException(__('Your passkey must verify you to confirm your sign-in.')))
                    ->setReason('user verification missing');
            }
            // The passkey that opened the session is the first factor: it cannot be the second one too.
            $signInPasskey = $this->getSignInPasskeyId();
            if ($signInPasskey && $signInPasskey === (int)$result->getCredential()->getId()) {
                throw (new PasskeyException($this->sameFactorRefusal()))
                    ->setReason('the passkey that opened the session');
            }

            return $result;
        } catch (LocalizedException $exception) {
            $this->activityLog->add(ActivityLog::CATEGORY_FAILURE, ActivityLog::EVENT_SECOND_FACTOR_FAILED, [
                'area' => ActivityLog::AREA_ADMIN,
                'account_id' => (int)$user->getId(),
                'account_name' => (string)$user->getUserName(),
                'actor_type' => ActivityLog::ACTOR_SYSTEM,
                'detail' => $exception instanceof PasskeyException ? $exception->getReason() : $exception->getMessage(),
            ]);
            $this->alert->event(
                'IAM_PasskeyTwoFactorAuth',
                'Passkey second factor refused',
                AlertInterface::LEVEL_WARNING,
                (string)$user->getUserName(),
                $exception->getMessage()
            );
            throw $exception;
        }
    }

    /**
     * Passkey the admin session was opened with, if it was opened with a passkey.
     *
     * @return int 0 for a session opened with the password
     */
    private function getSignInPasskeyId(): int
    {
        return (int)$this->authSession->getData(AdminLogin::SESSION_SIGN_IN_PASSKEY);
    }

    /**
     * Message for a second factor answered by the passkey of the sign-in.
     *
     * @return \Magento\Framework\Phrase
     */
    private function sameFactorRefusal(): \Magento\Framework\Phrase
    {
        return __(
            'The passkey you signed in with cannot also be your second factor. Use another passkey or another method.'
        );
    }

    /**
     * The administrator as a passkey owner.
     *
     * @param User $user
     * @return Owner
     */
    private function owner(User $user): Owner
    {
        return new Owner(
            Owner::TYPE_ADMIN,
            (int)$user->getId(),
            (string)$user->getUserName(),
            trim((string)$user->getName())
        );
    }
}
