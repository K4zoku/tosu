{
  'targets': [
    {
      'target_name': 'tsprocess_sec',
      'sources': ['../lib/functions.cc', '../lib/memory/memory_sec_linux.cc'],
      'include_dirs': ["<!@(node -p \"require('node-addon-api').include\")"],
      'dependencies': ["<!(node -p \"require('node-addon-api').gyp\")"],
      'cflags_cc': ['-std=c++20', '-fno-exceptions'],
      'defines': ['NAPI_DISABLE_CPP_EXCEPTIONS', 'TOSU_SEC_IPC_CLIENT'],
    },
  ],
}
