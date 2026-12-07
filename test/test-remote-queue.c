#include "mimalloc.h"
#include "mimalloc/internal.h"
#include <stdio.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "failed: %s\n", #expr); return 1; } } while (0)

// Split producer operations at publication gaps instead of depending on timing.
static int test_publication(void) {
  static mi_heap_t heap;
  static mi_page_t page;
  static uintptr_t words[3][2];
  mi_block_t* a = (mi_block_t*)words[0];
  mi_block_t* b = (mi_block_t*)words[1];
  mi_block_t* c = (mi_block_t*)words[2];
  CHECK(mi_page_remote_reserve(&page, a) == NULL);
  CHECK(mi_heap_delayed_reserve(&heap, a) == NULL);
  CHECK(mi_heap_delayed_try_pop(&heap) == NULL);
  mi_heap_delayed_publish(&heap, NULL, a);
  CHECK(mi_page_remote_reserve(&page, b) == a);

  // Another page appends while a still looks like the final heap entry.
  CHECK(mi_heap_delayed_reserve(&heap, c) == a);
  CHECK(mi_heap_delayed_try_pop(&heap) == NULL);
  mi_heap_delayed_publish(&heap, a, c);
  CHECK(mi_heap_delayed_try_pop(&heap) == a);
  CHECK(mi_heap_delayed_try_pop(&heap) == c);

  mi_block_t* end = mi_atomic_exchange_ptr_acq_rel(mi_block_t, &page.remote_last, NULL);
  CHECK(end == b);
  CHECK(mi_page_remote_next(&page, a) == NULL);
  // A new batch can publish before the final link in the old batch arrives.
  CHECK(mi_page_remote_reserve(&page, c) == NULL);
  CHECK(mi_heap_delayed_reserve(&heap, c) == NULL);
  mi_heap_delayed_publish(&heap, NULL, c);
  mi_page_remote_reattach(&heap, &page, a, end);
  CHECK(mi_page_remote_next(&page, c) == a);
  mi_page_remote_link(&page, a, b);  // the paused producer still owns this link
  CHECK(mi_page_remote_next(&page, a) == end);
  CHECK(mi_heap_delayed_try_pop(&heap) == c);
  CHECK(mi_atomic_exchange_ptr_acq_rel(mi_block_t, &page.remote_last, NULL) == end);
  CHECK(mi_heap_delayed_try_pop(&heap) == NULL);
  return 0;
}

#if MI_USE_PTHREADS
static void* free_batch(void* arg) {
  void** blocks = (void**)arg;
  for (size_t i = 0; i < 32; i++) mi_free(blocks[i]);
  return NULL;
}

static bool mi_cdecl count_live(const mi_heap_t* heap, const mi_heap_area_t* area, void* block, size_t size, void* arg) {
  MI_UNUSED(heap); MI_UNUSED(area); MI_UNUSED(size);
  if (block != NULL) (*(size_t*)arg)++;
  return true;
}

static int test_heap_batch(void) {
  mi_heap_t* heap = mi_heap_new();
  CHECK(heap != NULL);
  mi_heap_guarded_set_sample_rate(heap, 0, 0);
  void* blocks[33];
  for (size_t i = 0; i < 33; i++) {
    blocks[i] = mi_heap_malloc(heap, (i == 31 ? 128 : 1));
    CHECK(blocks[i] != NULL);
  }
  pthread_t t;
  CHECK(pthread_create(&t, NULL, &free_batch, blocks) == 0);
  CHECK(pthread_join(t, NULL) == 0);
  mi_page_t* page = NULL;
  for (size_t i = 0; i <= MI_BIN_FULL && page == NULL; i++) {
    for (mi_page_t* p = heap->pages[i].first; p != NULL; p = p->next) {
      if (mi_atomic_load_ptr_relaxed(mi_block_t, &p->remote_last) == blocks[30]) { page = p; break; }
    }
  }
  CHECK(page != NULL);
  CHECK(mi_atomic_load_ptr_acquire(mi_block_t, &heap->thread_delayed_free) == blocks[0]);
  CHECK(mi_atomic_load_ptr_acquire(mi_block_t, &heap->thread_delayed_last) == blocks[31]);
  const size_t used = page->used;
  // Withhold the second link. Collect the first block and the other page,
  // but leave the suffix (including its still-writable first link) queued.
  mi_page_remote_link(page, (mi_block_t*)blocks[1], NULL);
  mi_heap_collect(heap, false);
  CHECK(page->used == used - 1);
  CHECK(mi_atomic_load_ptr_acquire(mi_block_t, &heap->thread_delayed_free) == blocks[1]);
  CHECK(mi_atomic_load_ptr_acquire(mi_block_t, &heap->thread_delayed_last) == blocks[1]);
  // Now the singleton hits the same gap with no completed prefix.
  mi_heap_collect(heap, false);
  CHECK(page->used == used - 1);
  CHECK(mi_atomic_load_ptr_acquire(mi_block_t, &heap->thread_delayed_free) == blocks[1]);
  mi_page_remote_link(page, (mi_block_t*)blocks[1], (mi_block_t*)blocks[2]);
  size_t live = 0;
  CHECK(mi_heap_visit_blocks(heap, true, &count_live, &live));
  CHECK(live == 1);
  mi_free(blocks[32]);
  mi_heap_delete(heap);
  return 0;
}

static void* allocate_then_exit(void* arg) {
  void** blocks = (void**)arg;
  for (size_t i = 0; i < 33; i++) blocks[i] = mi_malloc(1);
  mi_thread_done();
  return NULL;
}

static int test_abandoned_batch(void) {
  void* blocks[33];
  pthread_t t;
  CHECK(pthread_create(&t, NULL, &allocate_then_exit, blocks) == 0);
  CHECK(pthread_join(t, NULL) == 0);
  for (size_t i = 0; i < 33; i++) CHECK(blocks[i] != NULL);
  long reclaim = mi_option_get(mi_option_abandoned_reclaim_on_free);
  mi_option_disable(mi_option_abandoned_reclaim_on_free);
  free_batch(blocks);
  mi_option_set(mi_option_abandoned_reclaim_on_free, reclaim);
  mi_collect(true);
  CHECK(mi_heap_contains_block(mi_heap_get_default(), blocks[32]));
  mi_free(blocks[32]);
  return 0;
}
#endif

int main(void) {
  for (size_t size = 0; size <= sizeof(void*); size++) {
    CHECK(mi_good_size(size) >= 2*sizeof(uintptr_t) + MI_PADDING_SIZE);
    void* p = mi_malloc(size);
    CHECK(p != NULL);
    #if !MI_PADDING && !MI_GUARDED
    CHECK(mi_usable_size(p) >= 2*sizeof(uintptr_t));
    #endif
    mi_free(p);
  }
  CHECK(test_publication() == 0);
  #if MI_USE_PTHREADS
  CHECK(test_heap_batch() == 0);
  CHECK(test_abandoned_batch() == 0);
  #endif
  return 0;
}
