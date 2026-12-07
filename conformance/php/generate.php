<?php

// Runs every case in ../cases through kovah/laravel-socialite-oidc v0.8.0 and writes
// ../fixtures/<group>.json with a provenance header.

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use Illuminate\Http\Request;
use Illuminate\Session\ArraySessionHandler;
use Illuminate\Session\Store as SessionStore;
use Illuminate\Support\Facades\Facade;
use SocialiteProviders\Manager\Config as SocialiteConfig;
use SocialiteProviders\OIDC\Provider;

// Wire a minimal in-memory `cache` service for `Cache::remember(...)` inside Provider::getJwks().
$cache = new class {
    /** @var array<string, mixed> */
    private array $store = [];

    public function flush(): void
    {
        $this->store = [];
    }

    /** @param callable(): mixed $callback */
    public function remember(string $key, int $ttl, callable $callback): mixed
    {
        if (! array_key_exists($key, $this->store)) {
            $this->store[$key] = $callback();
        }

        return $this->store[$key];
    }
};

$app = new ArrayObject(['cache' => $cache]);
Facade::setFacadeApplication($app);

/**
 * Thin test harness exposing Provider's protected methods cleanly without altering behaviour.
 */
final class OracleProvider extends Provider
{
    public function oracleAuthUrl(string $state): string
    {
        return $this->getAuthUrl($state);
    }

    /** @return array<string, mixed> */
    public function oracleDiscovery(): array
    {
        return $this->getOpenIdConfig();
    }

    public function oracleVerifyJwt(string $jwt): object
    {
        return $this->verifyAndDecodeJWT($jwt);
    }

    /** @param array<string, mixed> $claims */
    public function oracleMapUser(array $claims): \SocialiteProviders\Manager\OAuth2\User
    {
        return $this->mapUserToObject($claims);
    }
}

/**
 * @param array<string, mixed> $query
 * @param array<string, mixed> $sessionData
 * @param array<string, mixed> $extraConfig
 * @param list<Response> $responses
 */
function makeProvider(
    array $query,
    array $sessionData,
    string $clientId,
    string $clientSecret,
    string $redirectUri,
    array $extraConfig,
    array $responses,
): OracleProvider {
    $app = Facade::getFacadeApplication();
    $app['cache']->flush();
    Facade::clearResolvedInstances();

    $request = Request::create('/auth/oidc/callback', 'GET', $query);
    $session = new SessionStore('oidc-conformance', new ArraySessionHandler(120));
    foreach ($sessionData as $k => $v) {
        $session->put($k, $v);
    }
    $request->setLaravelSession($session);

    $provider = new OracleProvider($request, $clientId, $clientSecret, $redirectUri);
    $provider->setConfig(new SocialiteConfig($clientId, $clientSecret, $redirectUri, $extraConfig));

    $mock = new MockHandler($responses);
    $provider->setHttpClient(new Client(['handler' => HandlerStack::create($mock)]));

    return $provider;
}

$casesDir = dirname(__DIR__) . '/cases';
$outDir = dirname(__DIR__) . '/fixtures';
@mkdir($outDir, 0o755, true);

$installed = json_decode((string) file_get_contents(__DIR__ . '/vendor/composer/installed.json'), true, flags: JSON_THROW_ON_ERROR);
$versions = [];
foreach ($installed['packages'] ?? $installed as $package) {
    $versions[$package['name']] = $package['version'];
}
ksort($versions);

$files = glob($casesDir . '/*.json') ?: [];
sort($files);

foreach ($files as $file) {
    $group = basename($file, '.json');
    $cases = json_decode((string) file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
    $out = [];
    foreach ($cases['cases'] as $case) {
        $out[] = ['id' => $case['id'], 'out' => dispatch($case)];
    }
    $fixture = [
        'generated_by' => [
            'generator' => 'conformance/php/generate.php',
            'php' => PHP_VERSION,
            'packages' => $versions,
        ],
        'group' => $group,
        'cases' => $out,
    ];
    file_put_contents(
        "$outDir/$group.json",
        json_encode($fixture, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n"
    );
}

/** @param array<string, mixed> $case */
function dispatch(array $case): mixed
{
    return match ($case['fn']) {
        'auth_url' => runAuthUrl($case),
        'provider_metadata' => [
            'identifier' => Provider::IDENTIFIER,
            'additional_config_keys' => Provider::additionalConfigKeys(),
        ],
        'discovery' => runDiscovery($case),
        'verify_jwt' => runVerifyJwt($case),
        'map_user' => runMapUser($case),
        'callback_flow' => runCallbackFlow($case),
        default => throw new InvalidArgumentException("unknown fn {$case['fn']}"),
    };
}

/** @param array<string, mixed> $case */
function runAuthUrl(array $case): array
{
    $discovery = json_encode([
        'issuer' => $case['base_url'],
        'authorization_endpoint' => $case['authorization_endpoint'],
        'token_endpoint' => rtrim($case['base_url'], '/') . '/token',
    ], JSON_THROW_ON_ERROR);

    $extraConfig = ['base_url' => $case['base_url']];
    if ($case['scopes'] !== null) {
        $extraConfig['scopes'] = $case['scopes'];
    }

    $provider = makeProvider(
        [],
        ['nonce' => $case['nonce']],
        $case['client_id'],
        'client-secret',
        $case['redirect_uri'],
        $extraConfig,
        [new Response(200, ['Content-Type' => 'application/json'], $discovery)],
    );

    if ($case['scopes'] !== null) {
        $provider->setScopes($case['scopes']);
    }
    if (! empty($case['extra_params'])) {
        $provider->with($case['extra_params']);
    }

    $url = $provider->oracleAuthUrl($case['state']);
    $parts = parse_url($url);
    $query = [];
    if (isset($parts['query'])) {
        parse_str($parts['query'], $query);
    }
    ksort($query);

    return [
        'url' => $url,
        'base' => ($parts['scheme'] ?? '') . '://' . ($parts['host'] ?? '') . ($parts['path'] ?? ''),
        'query' => $query,
    ];
}

/** @param array<string, mixed> $case */
function runDiscovery(array $case): array
{
    $provider = makeProvider(
        [],
        [],
        'client-app',
        'client-secret',
        'https://app.example.com/callback',
        ['base_url' => $case['base_url']],
        [new Response((int) $case['status'], ['Content-Type' => 'application/json'], (string) $case['body'])],
    );

    try {
        $doc = $provider->oracleDiscovery();
        return ['ok' => true, 'document' => $doc];
    } catch (Throwable $e) {
        return ['ok' => false, 'exception' => get_class($e)];
    }
}

/** @param array<string, mixed> $case */
function runVerifyJwt(array $case): array
{
    $responses = [];
    $extraConfig = [
        'base_url' => 'https://idp.example.com',
        'verify_jwt' => true,
    ];

    if ($case['public_key_pem'] !== null) {
        $extraConfig['jwt_public_key'] = $case['public_key_pem'];
    } else {
        $discovery = json_encode([
            'issuer' => 'https://idp.example.com',
            'authorization_endpoint' => 'https://idp.example.com/authorize',
            'token_endpoint' => 'https://idp.example.com/token',
            'jwks_uri' => 'https://idp.example.com/.well-known/jwks.json',
        ], JSON_THROW_ON_ERROR);
        $responses[] = new Response(200, ['Content-Type' => 'application/json'], $discovery);
        $responses[] = new Response(200, ['Content-Type' => 'application/json'], json_encode($case['jwks'], JSON_THROW_ON_ERROR));
    }

    $provider = makeProvider(
        [],
        ['nonce' => $case['expected_nonce']],
        'client-app',
        'client-secret',
        'https://app.example.com/callback',
        $extraConfig,
        $responses,
    );

    try {
        $payload = $provider->oracleVerifyJwt($case['token']);
        return [
            'ok' => true,
            'sub' => $payload->sub ?? null,
            'email' => $payload->email ?? null,
            'nonce' => $payload->nonce ?? null,
        ];
    } catch (Throwable $e) {
        return [
            'ok' => false,
            'exception' => get_class($e),
        ];
    }
}

/** @param array<string, mixed> $case */
function runMapUser(array $case): array
{
    $provider = makeProvider(
        [],
        [],
        'client-app',
        'client-secret',
        'https://app.example.com/callback',
        ['base_url' => 'https://idp.example.com'],
        [],
    );

    $user = $provider->oracleMapUser($case['claims']);

    return [
        'id' => $user->getId(),
        'email' => $user->getEmail(),
        'name' => $user->getName(),
        'nickname' => $user->getNickname(),
        'given_name' => $user->given_name ?? null,
        'family_name' => $user->family_name ?? null,
        'idp' => $user->idp ?? null,
        'role' => $user->role ?? null,
        'groups' => $user->groups ?? null,
    ];
}

/** @param array<string, mixed> $case */
function runCallbackFlow(array $case): array
{
    $discovery = json_encode([
        'issuer' => 'https://idp.example.com',
        'authorization_endpoint' => 'https://idp.example.com/authorize',
        'token_endpoint' => 'https://idp.example.com/token',
        'userinfo_endpoint' => 'https://idp.example.com/userinfo',
    ], JSON_THROW_ON_ERROR);

    $tokenBody = [
        'access_token' => $case['access_token'],
        'token_type' => 'Bearer',
        'expires_in' => $case['expires_in'],
        'id_token' => $case['id_token'],
    ];
    if ($case['refresh_token'] !== null) {
        $tokenBody['refresh_token'] = $case['refresh_token'];
    }

    $responses = [
        new Response(200, ['Content-Type' => 'application/json'], $discovery),
        new Response(200, ['Content-Type' => 'application/json'], json_encode($tokenBody, JSON_THROW_ON_ERROR)),
    ];
    if ($case['userinfo_response'] !== null) {
        $responses[] = new Response(
            200,
            ['Content-Type' => 'application/json'],
            json_encode($case['userinfo_response'], JSON_THROW_ON_ERROR)
        );
    }

    $provider = makeProvider(
        ['code' => 'auth-code-001', 'state' => $case['returned_state']],
        ['state' => $case['saved_state'], 'nonce' => $case['saved_nonce']],
        'client-app',
        'client-secret',
        'https://app.example.com/callback',
        [
            'base_url' => 'https://idp.example.com',
            'verify_jwt' => true,
            'jwt_public_key' => $case['public_key_pem'],
        ],
        $responses,
    );

    try {
        $user = $provider->user();
        return [
            'ok' => true,
            'id' => $user->getId(),
            'email' => $user->getEmail(),
            'name' => $user->getName(),
            'token' => $user->token,
            'refresh_token' => $user->refreshToken,
            'expires_in' => $user->expiresIn,
        ];
    } catch (Throwable $e) {
        return [
            'ok' => false,
            'exception' => get_class($e),
        ];
    }
}
