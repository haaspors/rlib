
rlibtest_sources = [
  'raes.c',
  'rasn1ber.c',
  'rasn1der.c',
  'rasn1enc.c',
  'rasn1oid.c',
  'ratomic.c',
  'rargparse.c',
  'rbase64.c',
  'rbitops.c',
  'rbitset.c',
  'rbuffer.c',
  'rcblist.c',
  'rcbqueue.c',
  'rcbrlist.c',
  'rchacha20.c',
  'rchacha20poly1305.c',
  'rclock.c',
  'rcpufeatures.c',
  'rcrc.c',
  'rcryptobackend.c',
  'rcryptocert.c',
  'rcryptocipher.c',
  'rtruststore.c',
  'rcryptohmac.c',
  'rcryptokey.c',
  'rcryptopem.c',
  'rcryptoprng.c',
  'rcryptosrtpciphersuite.c',
  'rcryptotlsciphersuite.c',
  'rdh.c',
  'rdictionary.c',
  'rdsa.c',
  'recdh.c',
  'recdsa.c',
  'recurve.c',
  'recurve-edwards.c',
  'red25519.c',
  'red448.c',
  'recurve-montgomery.c',
  'rxdh.c',
  'rdirtree.c',
  'relf.c',
  'rendianness.c',
  'renv.c',
  'revloop.c',
  'revwakeup.c',
  'rfile.c',
  'rfileio.c',
  'rfs.c',
  'rhashset.c',
  'rhashtable.c',
  'rhttp.c',
  'rhzrptr.c',
  'rjson.c',
  'rjson_parser.c',
  'rkdf.c',
  'rkvptrarray.c',
  'rlist.c',
  'rlog.c',
  'rmacho.c',
  'rmemallocator.c',
  'rmem.c',
  'rmemfile.c',
  'rmemnuma.c',
  'rmodule.c',
  'rnetif.c',
  'rmpint.c',
  'rmpint_fe.c',
  'rmsgdigest.c',
  'rpe.c',
  'rpoll.c',
  'rpoly1305.c',
  'rprng-kiss.c',
  'rprng-mt.c',
  'rproc.c',
  'rptrarray.c',
  'rqueuelist.c',
  'rqueuering.c',
  'rrand.c',
  'rref.c',
  'rrsa.c',
  'rrtc.c',
  'rrtcicecandidate.c',
  'rrtcrtpparameters.c',
  'rrtcrtptransceiver.c',
  'rrtcsessiondescription.c',
  'rrtp.c',
  'rsdp.c',
  'rsignal.c',
  'rslist.c',
  'rsocketaddress.c',
  'rsrtp.c',
  'rstr.c',
  'rstring.c',
  'rstun.c',
  'rsys.c',
  'rtest.c',
  'rthread.c',
  'rthreadpool.c',
  'rtime.c',
  'rtimeoutcblist.c',
  'rtls.c',
  'rtls13.c',
  'rtlsclient.c',
  'rtlsserver.c',
  'rtty.c',
  'runicode.c',
  'runicode-props.c',
  'ruri.c',
]

# Where only some of the tests in a file need these, see needs.h.
if rlib_have_threads
  rlibtest_sources += [ 'rtaskqueue.c' ]
endif
if rlib_have_sockets
  rlibtest_sources += [
    'revtcp.c',
    'revudp.c',
    'rhttpclient.c',
    'rhttpserver.c',
    'rresolve.c',
    'rrtcicetransport.c',
    'rsocket.c',
  ]
endif

rlibtest = executable('rlibtest',
  sources : rlibtest_sources,
  include_directories : inc,
  dependencies : [ libm, libdl, libthread, librt, libcrypto ],
  link_with : librlib,
  # On Android the .rtest-section walker can't run (bionic has no dlinfo before
  # API 30), so the runner falls back to dlsym'ing the _r_test_sym* pointers --
  # which only reach .dynsym if the executable is linked --export-dynamic. The
  # other platforms locate the section directly and don't need it, unless rlib is
  # built without support for files, which it is read from.
  export_dynamic : host_machine.system() == 'android' or not rlib_have_files,
  install : false)

# Tests have their timeouts for a plain build, and TSan makes some of them many times slower.
rlibtest_env = environment()
if get_option('b_sanitize').contains('thread')
  rlibtest_env.set('RTIMEOUT_MULTIPLIER', '4')
endif

# The whole suite is one test to meson. With sanitizers it takes several minutes on CI.
test('rlib test', rlibtest, env : rlibtest_env, timeout : 1200)

if host_machine.system() == 'android'
  # JNI bridge for the instrumented trust-store test (test/android). meson builds
  # the .so -- Gradle/AGP cannot drive meson -- and the Gradle harness packages it
  # into the instrumentation APK. jni.h comes from the NDK sysroot.
  shared_library('rtruststore_androidtest',
    'android/jni/rtruststore_androidtest.c',
    include_directories : inc,
    dependencies : [ libm, libdl, libthread, librt ],
    link_with : librlib,
    install : false)
endif
