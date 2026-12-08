<?php
// Software inventory: what composer.lock yields, and `direct` -- the mark
// that separates the packages the site asks for from the ones those depend
// on (sdk/protocols/inventory.md).
//
//   php test/InventoryTest.php
// (No dependencies: the package has none, so this is plain PHP, not PHPUnit.)

require __DIR__ . '/../src/Core.php';
require __DIR__ . '/../src/Inventory.php';

use AnalyticsPlatform\Core;
use AnalyticsPlatform\Inventory;

$failed = 0;
$checked = 0;
function check($name, $ok)
{
    global $failed, $checked;
    $checked++;
    if (!$ok) {
        $failed++;
        fwrite(STDERR, "FAIL: $name\n");
    }
}

$root = sys_get_temp_dir() . '/inventory-test-' . getmypid();
@mkdir($root, 0700, true);

file_put_contents($root . '/composer.lock', json_encode(array(
    'packages' => array(
        array('name' => 'guzzlehttp/guzzle', 'version' => 'v7.8.1'),
        array('name' => 'guzzlehttp/psr7', 'version' => '2.6.2'),
        array('name' => 'monolog/monolog', 'version' => '3.5.0'),
        array('name' => 'broken/nothing'),
    ),
    'packages-dev' => array(
        array('name' => 'phpunit/phpunit', 'version' => '10.5.0'),
    ),
)));

$core = new Core(array('site_id' => str_repeat('a', 24), 'secret' => 'test-secret', 'endpoint' => 'https://example.invalid'));
$inventory = new Inventory($core, array('root' => $root));

$packages = $inventory->composerPackages();
$byName = array();
foreach ($packages as $package) {
    $byName[$package['name']] = $package;
}

check('reads composer.lock, leaving packages-dev out', count($packages) === 3 && !isset($byName['phpunit/phpunit']));
check('drops the leading v from a version', isset($byName['guzzlehttp/guzzle']) && $byName['guzzlehttp/guzzle']['version'] === '7.8.1');
check('every package is Packagist', $byName['monolog/monolog']['ecosystem'] === 'Packagist');
check('skips an entry with no version', !isset($byName['broken/nothing']));

// Without a composer.json nothing is marked, and the list still goes up.
check('no manifest, nothing marked', !isset($byName['guzzlehttp/guzzle']['direct']));

file_put_contents($root . '/composer.json', json_encode(array(
    'require' => array(
        'php' => '>=8.1',
        'ext-json' => '*',
        'lib-curl' => '*',
        'GuzzleHttp/Guzzle' => '^7.0',
    ),
    'require-dev' => array('phpunit/phpunit' => '^10'),
)));

$marked = array();
foreach ($inventory->composerPackages() as $package) {
    $marked[$package['name']] = $package;
}

check('marks what composer.json requires', !empty($marked['guzzlehttp/guzzle']['direct']));
check('a dependency of a dependency is not marked', !isset($marked['guzzlehttp/psr7']['direct']));
check('matches the name whatever its case, as Composer does', !empty($marked['guzzlehttp/guzzle']['direct']));
check('require-dev is not a choice this list carries', !isset($marked['monolog/monolog']['direct']));

$names = $inventory->requiredNames($root . '/composer.lock');
check('php itself is a requirement, not a package', !isset($names['php']));
check('ext- and lib- entries are left out', !isset($names['ext-json']) && !isset($names['lib-curl']));
check('the one real requirement is kept, lower-cased', isset($names['guzzlehttp/guzzle']) && count($names) === 1);

// The dashboard's Check now: the switches carry {id, at}, and the request
// is answered once, only while it is under two minutes old.
$store = $root . '/store';
$options = array('site_id' => str_repeat('b', 24), 'secret' => 'test-secret', 'endpoint' => 'https://example.invalid', 'storage' => $store);
$id = str_repeat('c', 24);
$wanted = function (?array $refresh = null, ?array $state = null, $on = true) use ($options, $root) {
    $writer = new Core($options);
    $writer->ensureDir();
    $writer->writePhp('switches.php', array('fetched' => time(), 'sync' => 60, 'etag' => '',
        'modules' => $on ? array() : array('inventory' => false), 'inventory_refresh' => $refresh));
    $writer->writePhp('inventory.php', $state ? $state : array('next_at' => time() + 3600));
    $inventory = new Inventory(new Core($options), array('root' => $root));
    return $inventory->refreshWanted();
};
$now = gmdate('Y-m-d\TH:i:s\Z');
check('a new request is wanted', $wanted(array('id' => $id, 'at' => $now)) === $id);
check('no request, nothing wanted', $wanted(null) === null);
check('a request over two minutes old is let go', $wanted(array('id' => $id, 'at' => gmdate('Y-m-d\TH:i:s\Z', time() - 130))) === null);
check('the collector\'s milliseconds parse', $wanted(array('id' => $id, 'at' => gmdate('Y-m-d\TH:i:s', time() - 5) . '.123Z')) === $id);
check('inventory switched off, nothing wanted', $wanted(array('id' => $id, 'at' => $now), null, false) === null);
check('an answered request is not sent again',
    $wanted(array('id' => $id, 'at' => $now), array('next_at' => time() + 3600, 'refresh' => array('id' => $id, 'done' => true, 'at' => time()))) === null);
check('a failed send waits 30 seconds',
    $wanted(array('id' => $id, 'at' => $now), array('next_at' => time() + 3600, 'refresh' => array('id' => $id, 'done' => false, 'at' => time() - 10))) === null);
check('then is tried again',
    $wanted(array('id' => $id, 'at' => $now), array('next_at' => time() + 3600, 'refresh' => array('id' => $id, 'done' => false, 'at' => time() - 40))) === $id);
check('a clock a little behind ours still answers', $wanted(array('id' => $id, 'at' => gmdate('Y-m-d\TH:i:s\Z', time() + 30))) === $id);
check('but not one far behind', $wanted(array('id' => $id, 'at' => gmdate('Y-m-d\TH:i:s\Z', time() + 90))) === null);
// A worker that waited for the lock while another answered sends nothing.
$wanted(array('id' => $id, 'at' => $now), array('next_at' => time() + 3600, 'refresh' => array('id' => $id, 'done' => true, 'at' => time())));
$late = new Inventory(new Core($options), array('root' => $root));
$sentNothing = $late->run($id) === array();
$kept = (new Core($options))->readPhp('inventory.php');
check('an answer sent meanwhile stops a second send', $sentNothing && !empty($kept['refresh']['done']));
check('an answer to an earlier request doesn\'t count',
    $wanted(array('id' => $id, 'at' => $now), array('next_at' => time() + 3600, 'refresh' => array('id' => str_repeat('d', 24), 'done' => true, 'at' => time()))) === $id);
$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($store, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
foreach ($files as $file) {
    $file->isDir() ? @rmdir($file->getPathname()) : @unlink($file->getPathname());
}
@rmdir($store);

@unlink($root . '/composer.lock');
@unlink($root . '/composer.json');
@rmdir($root);

echo ($failed ? "FAILED" : "OK") . ": $checked checks, $failed failed\n";
exit($failed ? 1 : 0);
