<?php

declare(strict_types=1);

/**
 * Copyright 1999-2026 The Horde Project (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 *
 * @author   Chuck Hagenbuch <chuck@horde.org>
 * @author   Michael Slusarz <slusarz@horde.org>
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;

/**
 * Asserts identity from request context.
 *
 * A TransparentProvider inspects an incoming HTTP request for identity
 * assertions (client certificates, HTTP headers, IP ranges, tokens).
 * Configuration determines which assertions it inspects.
 *
 * Returns AuthResultSuccess if the request provides a trusted identity
 * assertion. Returns null if the request lacks a supported assertion.
 *
 * Throws for infrastructure failures.
 */
interface TransparentProvider
{
    /**
     * Extract an identity assertion from the incoming HTTP request.
     *
     * Inspects request attributes such as headers, client certificates,
     * IP address, cookies, and query parameters for supported assertions.
     *
     * Returns null if the request lacks a supported identity assertion.
     * The caller may try another provider.
     *
     * @param ServerRequestInterface $request The incoming HTTP request to inspect
     *
     * @return AuthResultSuccess|null Success if identity is confidently asserted;
     *         null if the request lacks a supported identity assertion.
     *
     * @throws RuntimeException On infrastructure failure (misconfiguration,
     *         required extension missing)
     */
    public function extractIdentity(ServerRequestInterface $request): ?AuthResultSuccess;
}
