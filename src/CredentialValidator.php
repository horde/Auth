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

use RuntimeException;

/**
 * Validates credentials against a backend.
 *
 * A CredentialValidator accepts user supplied credentials such as a username
 * and password. It reports whether the backend considers them valid.
 *
 * Authentication failures are returned as AuthResultFail.
 * Infrastructure failures such as an unreachable or misconfigured backend throw exceptions.
 */
interface CredentialValidator
{
    /**
     * Validate user supplied credentials against the backend.
     *
     * Returns AuthResultFail for authentication failures such as a wrong
     * password or unknown user.
     *
     * @param string $userId User identifier as presented by the user
     * @param array<string, mixed> $credentials Backend-specific credential data;
     *        at minimum ['password' => string]. Some backends accept additional
     *        keys (e.g. 'domain', 'otp').
     *
     * @return AuthResultSuccess|AuthResultFail Success carries the native key
     *         and optional metadata. Fail carries the reason code.
     *
     * @throws RuntimeException On infrastructure failure (backend unreachable,
     *         misconfigured, required extension missing)
     */
    public function validate(string $userId, array $credentials): AuthResultSuccess|AuthResultFail;
}
