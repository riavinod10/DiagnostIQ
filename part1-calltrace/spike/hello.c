#include <windows.h>
#include <stdio.h>

void ct_start(void);
void ct_stop(void);

static int fast_add(int a, int b)
{
    return a + b;
}

static void slow_io(void)
{
    Sleep(200);
}

static int work(int n)
{
    int total = 0;
    for (int i = 0; i < n; i++)
        total = fast_add(total, i);
    slow_io();
    return total;
}

int main(void)
{
    int result;
    ct_start();
    result = work(3);
    printf("work returned %d\n\n", result);
    ct_stop();
    return 0;
}
