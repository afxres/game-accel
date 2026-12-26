#pragma once

namespace ga::watch {

// `ga watch`: read-only live view over local monitor sockets.
// build is this binary's GA_BUILD_ID, compared with the daemon snapshot.
int cmd_watch(int argc, char** argv, const char* build);

}  // namespace ga::watch
