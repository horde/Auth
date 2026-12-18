<?php

declare(strict_types=1);

/**
 * Copyright 1999-2026 The Horde Project (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

/**
 * Access control policy for authentication flows.
 *
 * An AccessPolicy wraps authentication with pre-checks and post-checks for
 * account lockout, password expiration, rate limiting, IP restrictions and
 * two-factor authentication.
 *
 * Policies run before or after the system validates credentials.
 *
 * Typical caller flow:
 *
 *     $decision = $policy->preAuth($userId);
 *     if ($decision->isDenied()) { return $decision; }
 *
 *     $result = $driver->validate($userId, $credentials);
 *
 *     $decision = $policy->postAuth($userId, $result);
 *     // handle deny or requireAction
 */
interface AccessPolicy
{
    /**
     * Precheck called before credential validation.
     *
     * Use this to deny access early if account state makes validation
     * pointless. Examples include rate limits, password age policies, and
     * administrative locks.
     *
     * @param string $userId The user identifier about to be authenticated
     *
     * @return AccessDecision Allow to proceed with validation, or deny to
     *         stop the flow.
     */
    public function preAuth(string $userId): AccessDecision;

    /**
     * Post actions called after credential validation.
     *
     * Use this to record login attempts, enforce password renewal, trigger
     * auto-lockout after repeated failures or to advertise two-factor
     * authentication.
     *
     * @param string $userId The user who was authenticated
     * @param AuthResultSuccess|AuthResultFail $result The credential validation result
     *
     * @return AccessDecision Allow to proceed, deny to block valid credentials
     *         for hard expiration or requireAction to advise the caller.
     */
    public function postAuth(string $userId, AuthResultSuccess|AuthResultFail $result): AccessDecision;
}
