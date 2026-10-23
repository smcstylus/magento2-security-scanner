<?php
/**
 * SMCstylus M2 Scaner – temporary server-side PHP helper.
 *
 * @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
 * @copyright Copyright (c) 2026 Mihai Calin Simion
 * @license   MIT, see the LICENSE file
 * @link      https://github.com/smcstylus/magento2-security-scanner
 */
// Temporary helper: run once, deleted afterwards. The useful output is a single
// line "SMCJSON\t<json>"; the rest (PHP warnings) is ignored.
error_reporting(E_ALL & ~E_DEPRECATED);
ini_set('display_errors', '0');

function smc_out($ok, $payload)
{
    $j = $ok ? ['ok' => true, 'data' => $payload] : ['ok' => false, 'error' => (string)$payload];
    echo "\nSMCJSON\t", json_encode($j, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE), "\n";
}

function smc_clean_tags($om, array $tags)
{
    $tags = array_values(array_unique(array_filter($tags, 'is_string')));
    if (!$tags) {
        return 0;
    }
    $om->get(\Magento\Framework\App\CacheInterface::class)->clean($tags);
    $om->get(\Magento\PageCache\Model\Cache\Type::class)->clean('matchingAnyTag', $tags);
    $app = $om->get(\Magento\Framework\App\Config\ScopeConfigInterface::class)
        ->getValue('system/full_page_cache/caching_application');
    if ((int)$app === 2) {
        $om->get(\Magento\CacheInvalidate\Model\PurgeCache::class)->sendPurgeRequest($tags);
    }
    return count($tags);
}

// Cache tags of the touched product pages + the review blocks (Review::CACHE_TAG).
// Runs after successful writes: a cache exception (Redis, Varnish) cannot turn them
// into a failure; it is returned as text (null = cleaned).
function smc_review_tags($om, array $productIds)
{
    try {
        $tags = [\Magento\Review\Model\Review::CACHE_TAG];
        foreach (array_unique($productIds) as $pid) {
            $tags[] = \Magento\Catalog\Model\Product::CACHE_TAG . '_' . (int)$pid;
        }
        smc_clean_tags($om, $tags);
        return null;
    } catch (\Throwable $e) {
        return smc_err($e);
    }
}

function smc_ids($list)
{
    $out = [];
    foreach ((array)$list as $v) {
        if (is_int($v) && $v > 0) {
            $out[$v] = $v;
        }
    }
    return array_values($out);
}

function smc_err(\Throwable $e)
{
    return get_class($e) . ': ' . $e->getMessage();
}

// The loaded review, or an exception if it does not exist.
function smc_review($om, $id)
{
    $r = $om->get(\Magento\Review\Model\ReviewFactory::class)->create()->load($id);
    if (!$r->getId()) {
        throw new \RuntimeException('review not found');
    }
    return $r;
}

// The requested status: only Approved(1) / Pending(2) / Not Approved(3), as an integer.
function smc_status($args)
{
    $s = $args['status'] ?? null;
    if (!is_int($s) || !in_array($s, [1, 2, 3], true)) {
        throw new \InvalidArgumentException('invalid status');
    }
    return $s;
}

// The review's product (0 if the review is not on a product).
function smc_product_of($r)
{
    $isProduct = (int)$r->getEntityId() === (int)$r->getEntityIdByCode(\Magento\Review\Model\Review::ENTITY_PRODUCT_CODE);
    return $isProduct ? (int)$r->getEntityPkValue() : 0;
}

try {
    $cmd = $argv[1] ?? '';
    $args = json_decode(base64_decode($argv[2] ?? ''), true);
    if (!is_array($args)) {
        $args = [];
    }
    require 'app/bootstrap.php';
    $om = \Magento\Framework\App\Bootstrap::create(BP, $_SERVER)->getObjectManager();
    // Some models need the area; "already set" is tolerated.
    try {
        $om->get(\Magento\Framework\App\State::class)->setAreaCode('adminhtml');
    } catch (\Throwable $e) {
    }

    switch ($cmd) {
        case 'ping':
            smc_out(true, ['magento' => $om->get(\Magento\Framework\App\ProductMetadataInterface::class)->getVersion()]);
            break;
        case 'cache.clean_tags':
            smc_out(true, ['cleaned' => smc_clean_tags($om, $args['tags'] ?? [])]);
            break;
        // Like the admin's MassUpdateStatus: load -> setStatusId -> save -> aggregate.
        case 'review.set_status':
        // Like the admin's MassDelete: delete() re-aggregates in afterDeleteCommit.
        case 'review.delete':
            $done = $failed = $pids = [];
            if ($cmd === 'review.delete') {
                // as in the admin: without the flag, RemoveAction forbids delete() on protected models
                $om->get(\Magento\Framework\Registry::class)->register('isSecureArea', true, true);
            }
            foreach (smc_ids($args['ids'] ?? []) as $id) {
                try {
                    $status = $cmd === 'review.delete' ? 0 : smc_status($args);
                    $r = smc_review($om, $id);
                    $pids[] = smc_product_of($r);
                    if ($cmd === 'review.delete') {
                        $r->delete();
                    } else {
                        $r->setStatusId($status)->save();
                        $r->aggregate();
                    }
                    $done[] = $id;
                } catch (\Throwable $e) {
                    $failed[] = [$id, smc_err($e)];
                }
            }
            $cacheErr = smc_review_tags($om, array_filter($pids));
            smc_out(true, ['done' => $done, 'failed' => $failed, 'cache_error' => $cacheErr]);
            break;
        // Like Adminhtml\Product\Save: details + stores, then the votes, then aggregate.
        case 'review.save':
            $id = (int)($args['id'] ?? 0);
            $done = $failed = $pids = [];
            try {
                $status = smc_status($args);
                $r = smc_review($om, $id);
                $pids[] = smc_product_of($r);
                $res = $om->get(\Magento\Framework\App\ResourceConnection::class);
                $db = $res->getConnection();
                // the options are resolved before any write
                $options = [];
                foreach ((array)($args['ratings'] ?? []) as $pair) {
                    [$ratingId, $value] = [(int)$pair[0], (int)$pair[1]];
                    $optionId = $db->fetchOne(
                        $db->select()->from($res->getTableName('rating_option'), 'option_id')
                            ->where('rating_id = ?', $ratingId)->where('value = ?', $value)
                    );
                    if (!$optionId) {
                        throw new \RuntimeException("rating $ratingId has no option with value $value");
                    }
                    $options[$ratingId] = (int)$optionId;
                }
                $r->setTitle((string)$args['title'])
                    ->setDetail((string)$args['detail'])
                    ->setNickname((string)$args['nickname'])
                    ->setStatusId($status)
                    ->setStores(array_map('intval', (array)$args['stores']))
                    ->save();
                $votes = $om->create(\Magento\Review\Model\Rating\Option\Vote::class)
                    ->getResourceCollection()
                    ->setReviewFilter($id)
                    ->addOptionInfo()
                    ->load()
                    ->addRatingOptions();
                $ratingFactory = $om->get(\Magento\Review\Model\RatingFactory::class);
                foreach ($options as $ratingId => $optionId) {
                    if ($vote = $votes->getItemByColumnValue('rating_id', $ratingId)) {
                        $ratingFactory->create()->setVoteId($vote->getId())->setReviewId($id)->updateOptionVote($optionId);
                    } else {
                        $ratingFactory->create()->setRatingId($ratingId)->setReviewId($id)
                            ->addOptionVote($optionId, $r->getEntityPkValue());
                    }
                }
                $r->aggregate();
                $done[] = $id;
            } catch (\Throwable $e) {
                $failed[] = [$id, smc_err($e)];
            }
            $cacheErr = smc_review_tags($om, array_filter($pids));
            smc_out(true, ['done' => $done, 'failed' => $failed, 'cache_error' => $cacheErr]);
            break;
        // After a restore: the review summary and the rating aggregates, per product.
        case 'review.aggregate':
            $res = $om->get(\Magento\Framework\App\ResourceConnection::class);
            $db = $res->getConnection();
            $optionRes = $om->get(\Magento\Review\Model\ResourceModel\Rating\Option::class);
            $done = $failed = [];
            foreach (smc_ids($args['product_ids'] ?? []) as $pid) {
                try {
                    $r = $om->get(\Magento\Review\Model\ReviewFactory::class)->create();
                    $r->setEntityPkValue($pid)->setEntityId($r->getEntityIdByCode(\Magento\Review\Model\Review::ENTITY_PRODUCT_CODE));
                    $r->aggregate();
                    // the ratings with votes + the ones with stale aggregates (which must be deleted)
                    $ratingIds = [];
                    foreach (['rating_option_vote', 'rating_option_vote_aggregated'] as $t) {
                        $ratingIds = array_merge($ratingIds, $db->fetchCol(
                            $db->select()->distinct()->from($res->getTableName($t), 'rating_id')->where('entity_pk_value = ?', $pid)
                        ));
                    }
                    foreach (array_unique(array_map('intval', $ratingIds)) as $ratingId) {
                        $optionRes->aggregateEntityByRatingId($ratingId, $pid);
                    }
                    $done[] = $pid;
                } catch (\Throwable $e) {
                    $failed[] = [$pid, smc_err($e)];
                }
            }
            $cacheErr = smc_review_tags($om, $done);
            smc_out(true, ['done' => $done, 'failed' => $failed, 'cache_error' => $cacheErr]);
            break;
        default:
            smc_out(false, 'unknown command: ' . $cmd);
    }
} catch (\Throwable $e) {
    smc_out(false, get_class($e) . ': ' . $e->getMessage());
}
