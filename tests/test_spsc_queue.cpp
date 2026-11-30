#include <cstdint>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#include "netguard/spsc_queue.hpp"

namespace netguard {
namespace {

TEST(SpscQueueTest, RejectsInvalidCapacity) {
    EXPECT_THROW(SpscQueue<uint32_t>(0), std::invalid_argument);
    EXPECT_THROW(SpscQueue<uint32_t>(1), std::invalid_argument);
    EXPECT_THROW(SpscQueue<uint32_t>(3), std::invalid_argument);
    EXPECT_THROW(SpscQueue<uint32_t>(6), std::invalid_argument);
}

TEST(SpscQueueTest, NonBlockingFullAndEmptyBehavior) {
    SpscQueue<uint32_t> q(4);  // usable capacity = 3
    EXPECT_EQ(q.usable_capacity(), 3U);
    EXPECT_TRUE(q.empty());

    EXPECT_TRUE(q.try_push(10));
    EXPECT_TRUE(q.try_push(20));
    EXPECT_TRUE(q.try_push(30));
    EXPECT_FALSE(q.try_push(40));  // Non-blocking drop when full

    uint32_t out = 0;
    EXPECT_TRUE(q.try_pop(out));
    EXPECT_EQ(out, 10U);
    EXPECT_TRUE(q.try_pop(out));
    EXPECT_EQ(out, 20U);
    EXPECT_TRUE(q.try_pop(out));
    EXPECT_EQ(out, 30U);
    EXPECT_FALSE(q.try_pop(out));
    EXPECT_TRUE(q.empty());
}

TEST(SpscQueueTest, CrossThreadOrderAndDataIntegrityUnderTSan) {
    constexpr uint64_t kTotalItems = 100'000;
    SpscQueue<uint64_t> q(1024);

    uint64_t received_count = 0;
    uint64_t dropped_count = 0;
    bool order_monotonic = true;

    std::thread consumer([&]() {
        uint64_t last = 0;
        uint64_t val = 0;
        while (true) {
            if (q.try_pop(val)) {
                if (val == UINT64_MAX) {
                    break;
                }
                if (val <= last) {
                    order_monotonic = false;
                }
                last = val;
                received_count++;
            } else {
                std::this_thread::yield();
            }
        }
    });

    // Producer intentionally runs faster than consumer and drops non-blockingly when full.
    for (uint64_t i = 1; i <= kTotalItems; ++i) {
        if (!q.try_push(i)) {
            dropped_count++;
        }
    }
    while (!q.try_push(UINT64_MAX)) {
        std::this_thread::yield();
    }

    consumer.join();

    EXPECT_TRUE(order_monotonic);
    EXPECT_EQ(received_count + dropped_count, kTotalItems);
    EXPECT_GT(received_count, 0U);
}

}  // namespace
}  // namespace netguard
