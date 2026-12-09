/**
 * Passkey as a provider of Magento Two-Factor Authentication.
 *
 * The set-up and challenge pages: asks the browser for a passkey (or to create one) and sends the
 * answer to the server, which grants the sign-in.
 *
 * @package     IAM_PasskeyTwoFactorAuth
 * @copyright   Copyright (c) 2026 IAM Digital Services SL (https://iamdigitalservices.com)
 * @license     Commercial
 */
define(['IAM_Passkey/js/webauthn'], function (webauthn) {
    'use strict';

    /**
     * @param {Object} config
     * @param {String} config.optionsUrl
     * @param {String} config.verifyUrl
     * @param {Object} config.messages
     * @param {HTMLElement} element
     */
    return function (config, element) {
        var button = element.querySelector('[data-role="iam-passkey-tfa-button"]'),
            message = element.querySelector('[data-role="iam-passkey-tfa-message"]');

        /**
         * @param {String} text
         */
        function tell(text) {
            message.textContent = text;
            message.hidden = !text;
        }

        /**
         * Runs the ceremony the server asks for.
         */
        function run() {
            var mode = 'use';

            button.disabled = true;
            tell('');
            webauthn.post(config.optionsUrl).then(function (answer) {
                mode = answer.mode || 'use';

                return mode === 'create'
                    ? navigator.credentials.create({ publicKey: webauthn.decodeCreationOptions(answer.options) })
                    : navigator.credentials.get({ publicKey: webauthn.decodeRequestOptions(answer.options) });
            }).then(function (credential) {
                return webauthn.post(config.verifyUrl, {
                    mode: mode,
                    credential: JSON.stringify(webauthn.encodeCredential(credential))
                });
            }).then(function (answer) {
                window.location.assign(answer.redirect);
            }).catch(function (error) {
                button.disabled = false;
                if (webauthn.isCancellation(error)) {
                    tell(config.messages.cancelled);
                } else {
                    tell(error && error.name === 'ServerError' && error.message ? error.message : config.messages.failed);
                }
            });
        }

        if (!webauthn.isSupported()) {
            tell(config.messages.unsupported);

            return;
        }
        button.disabled = false;
        button.addEventListener('click', run);
    };
});
