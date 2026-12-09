<?php
/**
 * Passkey as a provider of Magento Two-Factor Authentication.
 *
 * @package     IAM_PasskeyTwoFactorAuth
 * @copyright   Copyright (c) 2026 IAM Digital Services SL (https://iamdigitalservices.com)
 * @license     Commercial
 */
declare(strict_types=1);

namespace IAM\PasskeyTwoFactorAuth\Model\Http;

use Magento\Framework\App\RequestInterface;

/**
 * Reads text parameters of a request.
 *
 * A parameter sent as "name[]=..." or "name[key]=..." comes as an array. Cast to a string, it stops the
 * request with "Array to string conversion" (an error page and a report, before the action could
 * refuse, log or count it); here it reads as empty instead, and goes the way of any invalid request.
 *
 * The same as IAM\Passkey\Model\Http\RequestParams, which only recent versions of IAM_Passkey have.
 */
class RequestParams
{
    /**
     * Value of a text parameter.
     *
     * @param RequestInterface $request
     * @param string $name
     * @return string empty when the parameter is missing or not a string
     */
    public function getString(RequestInterface $request, string $name): string
    {
        $value = $request->getParam($name);

        return is_string($value) ? $value : '';
    }

    /**
     * Whether a parameter was sent with a value that is not a string, such as an array.
     *
     * @param RequestInterface $request
     * @param string $name
     * @return bool false when it is missing
     */
    public function isMalformed(RequestInterface $request, string $name): bool
    {
        $value = $request->getParam($name);

        return $value !== null && !is_string($value);
    }
}
