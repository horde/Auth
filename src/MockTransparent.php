<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

use DateTimeImmutable;
use Psr\Http\Message\ServerRequestInterface;

final class MockTransparent implements Transparent, CapabilityAware
{
    public function __construct(private readonly ?string $userId = null)
    {
    }

    public function extractIdentity(ServerRequestInterface $request): ?AuthResultSuccess
    {
        return $this->userId === null
            ? null
            : new AuthResultSuccess('mock', new DateTimeImmutable(), $this->userId);
    }

    public function getCapabilities(): CapabilitySet
    {
        return CapabilitySet::from([Capability::CanAuthenticateTransparently]);
    }
}
