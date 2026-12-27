#include "../../debug/cpp/path_codec.c"
#include <assert.h>
#include <stdlib.h>

int main(void) {
    jint cells[MAX_ROWS * WIDTH];
    uint8_t out[MAX_BYTES];
    const jint valid[WIDTH] = {1,1,1,1,1,1,2,1,1,8};
    for (size_t i = 0; i < MAX_ROWS * WIDTH; ++i) cells[i] = valid[i % WIDTH];
    assert(!encode(NULL, WIDTH, out, MAX_BYTES));
    assert(!encode(cells, SIZE_MAX, out, MAX_BYTES));
    assert(!encode(cells, WIDTH, out, SIZE_MAX));
    for (size_t rows = 1; rows <= MAX_ROWS; ++rows) {
        size_t n = rows * WIDTH;
        assert(encode(cells, n, out, MAX_BYTES) == rows * 22);
        for (size_t capacity = 0; capacity < rows * 22; ++capacity) {
            out[capacity] = 0xff;
            assert(!encode(cells, n, out, capacity));
            assert(out[capacity] == 0xff);
        }
    }
    srand(1);
    for (int i = 0; i < 100000; ++i) {
        int j = rand() % (WIDTH * MAX_ROWS);
        cells[j] = (j % 2 ? -1 : 1) * rand();
        size_t length = (size_t)rand() % (WIDTH * (MAX_ROWS + 1));
        size_t capacity = (size_t)rand() % (MAX_BYTES + 1);
        assert(encode(cells, length, out, capacity) <= capacity);
        cells[j] = valid[j % WIDTH];
    }
    return 0;
}
