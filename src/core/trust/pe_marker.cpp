#include "core/trust/pe_marker.hpp"

#include "core/build_watermark.generated.hpp"

#pragma section(".haze", read)
extern "C" __declspec(allocate(".haze")) const char kHazeSectionMarker[] =
    "HAZE|brand=" HAZE_BRAND_ID_STR "|build=" HAZE_BUILD_ID_STR "|commit=" HAZE_COMMIT_STR
    "|src=" HAZE_SOURCE_HASH_STR;

namespace PeMarker
{
void Touch()
{
    volatile char sink = kHazeSectionMarker[0];
    (void)sink;
}

const char* MarkerData()
{
    return kHazeSectionMarker;
}
} // namespace PeMarker
