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
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

/**
 * Immutable value object representing an access control decision.
 *
 * Three possible states:
 * - allow: Go ahead
 * - deny: Block access with a reason field
 * - requireAction: Allow access and advise the caller. Use this for soft
 *   expiration or a soft 2FA policy.
 *
 * Best construct via named constructor static methods allow(), deny(), requireAction().
 */
class AccessDecision
{
    private const STATE_ALLOW = 'allow';
    private const STATE_DENY = 'deny';
    private const STATE_REQUIRE_ACTION = 'require_action';

    private function __construct(
        private readonly string $state,
        private readonly ?string $reason = null,
        private readonly ?string $action = null,
        private readonly array $metadata = [],
    ) {}

    /**
     * Create an "allow" decision.
     */
    public static function allow(): self
    {
        return new self(self::STATE_ALLOW);
    }

    /**
     * Create a "deny" decision.
     *
     * @param string $reason Machine readable reason code such as 'locked', 'hard_expired' or 'rate_limited'
     * @param array<string, mixed> $metadata Additional context similar to PSR Log bag of attributes ['locked_until' => DateTimeImmutable, 'attempts' => 5])
     */
    public static function deny(string $reason, array $metadata = []): self
    {
        return new self(self::STATE_DENY, reason: $reason, metadata: $metadata);
    }

    /**
     * Create a "require action" decision.
     *
     * @param string $action Machine readable action code such as 'change_password'
     * @param array<string, mixed> $metadata Additional context (e.g.
     *        ['expired_at' => DateTimeImmutable])
     */
    public static function requireAction(string $action, array $metadata = []): self
    {
        return new self(self::STATE_REQUIRE_ACTION, action: $action, metadata: $metadata);
    }

    public function isAllowed(): bool
    {
        return $this->state === self::STATE_ALLOW;
    }

    public function isDenied(): bool
    {
        return $this->state === self::STATE_DENY;
    }

    public function requiresAction(): bool
    {
        return $this->state === self::STATE_REQUIRE_ACTION;
    }

    /**
     * @return string|null The denial reason code, or null for another decision.
     */
    public function getReason(): ?string
    {
        return $this->reason;
    }

    /**
     * @return string|null The required action code. Null indicates no required action.
     */
    public function getAction(): ?string
    {
        return $this->action;
    }

    /**
     * @return array<string, mixed>
     */
    public function getMetadata(): array
    {
        return $this->metadata;
    }
}
