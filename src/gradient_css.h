// Same stops as the Windows GUI's hardcoded cubicGradient (direction: to bottom right).
#pragma once
static const char kGradientCss[] = "linear-gradient(to bottom right, rgb(5,5,16) 0%,rgb(5,5,16) 15%,rgb(5,6,17) 22%,rgb(5,6,17) 30%,rgb(5,7,18) 35%,rgb(5,8,19) 40%,rgb(5,9,21) 45%,rgb(4,11,23) 50%,rgb(4,12,24) 54%,rgb(4,14,26) 57%,rgb(4,16,28) 61%,rgb(4,18,30) 65%,rgb(3,21,34) 70%,rgb(3,24,38) 75%,rgb(2,29,43) 80%,rgb(2,33,48) 85%,rgb(1,39,54) 90%,rgb(1,44,61) 95%,rgb(0,48,64) 98%,rgb(0,51,68) 100%)";
struct GradientStop { float t; int r, g, b; };
static const GradientStop kGradientStops[] = {
    {0.0000f, 5, 5, 16},
    {0.1500f, 5, 5, 16},
    {0.2250f, 5, 6, 17},
    {0.3000f, 5, 6, 17},
    {0.3500f, 5, 7, 18},
    {0.4000f, 5, 8, 19},
    {0.4500f, 5, 9, 21},
    {0.5000f, 4, 11, 23},
    {0.5375f, 4, 12, 24},
    {0.5750f, 4, 14, 26},
    {0.6125f, 4, 16, 28},
    {0.6500f, 4, 18, 30},
    {0.7000f, 3, 21, 34},
    {0.7500f, 3, 24, 38},
    {0.8000f, 2, 29, 43},
    {0.8500f, 2, 33, 48},
    {0.9000f, 1, 39, 54},
    {0.9500f, 1, 44, 61},
    {0.9750f, 0, 48, 64},
    {1.0000f, 0, 51, 68}
};
