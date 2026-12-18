<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

use InvalidArgumentException;

/**
 * Immutable collection of driver capabilities.
 */
final class CapabilitySet
{
    /**
     * @param array<Capability> $capabilities
     */
    public function __construct(private readonly array $capabilities = [])
    {
        foreach ($this->capabilities as $capability) {
            if (!$capability instanceof Capability) {
                throw new InvalidArgumentException('Capabilities must be Capability enum values');
            }
        }
    }

    /**
     * @param iterable<Capability> $capabilities
     */
    public static function from(iterable $capabilities): self
    {
        $result = [];
        foreach ($capabilities as $capability) {
            $result[$capability->value] = $capability;
        }

        return new self(array_values($result));
    }

    public function has(Capability $capability): bool
    {
        return in_array($capability, $this->capabilities, true);
    }

    /**
     * @return list<Capability>
     */
    public function all(): array
    {
        return $this->capabilities;
    }

    public function intersect(self $other): self
    {
        return self::from(array_filter(
            $this->capabilities,
            static fn (Capability $capability): bool => $other->has($capability),
        ));
    }
}
