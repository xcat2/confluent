#!/usr/bin/python
import asyncio
from fnmatch import fnmatch
import glob
import logging
logging.getLogger('libarchive').addHandler(logging.NullHandler())
import libarchive
import hashlib
import os
try:
    from io import BytesIO
    import pycdlib
except ImportError:
    pycdlib = None
import shutil
import sys
import time
import yaml
if __name__ == '__main__':
    path = os.path.dirname(os.path.realpath(__file__))
    path = os.path.realpath(os.path.join(path, '..'))
    if path.startswith('/opt'):
        sys.path.append(path)

import confluent.exceptions as exc
import confluent.messages as msg
import confluent.tasks as tasks
import confluent.util as util

COPY = 1
EXTRACT = 2
EXTRACTUDF = 4
UTAR = 8
READFILES = set([
    '.disk/info',
    'media.1/products',
    'media.2/products',
    'install/media.1/products',
    '.DISCINFO',
    '.discinfo',
    'ISOLINUX.CFG',
    'zipl.prm',
    'sources/idwbinfo.txt',
])

HEADERSUMS = set([b'\x85\xeddW\x86\xc5\xbdhx\xbe\x81\x18X\x1e\xb4O\x14\x9d\x11\xb7C8\x9b\x97R\x0c-\xb8Ht\xcb\xb3'])
HASHPRINTS = {
    '69d5f1c5e4474d70b0fb5374bfcb29bf57ba828ff00a55237cd757e61ed71048': {'name': 'cumulus-broadcom-amd64-4.0.0', 'method': COPY},
}

from ctypes import byref, c_longlong, c_size_t, c_void_p

from libarchive.ffi import (
    write_header,
    read_data_block, write_data_block, write_finish_entry, ARCHIVE_EOF
)

def relax_umask():
    os.umask(0o22)


def makedirs(path, mode):
    try:
        os.makedirs(path, mode)
    except OSError as e:
        if e.errno != 17:
            raise

def symlink(src, targ):
    try:
        os.symlink(src, targ)
    except OSError as e:
        if e.errno != 17:
            raise


async def update_boot(profilename, initialimport=False):
    if profilename.startswith('/var/lib/confluent/public'):
        profiledir = profilename
    else:
        profiledir = '/var/lib/confluent/public/os/{0}'.format(profilename)
    profile = {}
    if profiledir.endswith('/'):
        profiledir = profiledir[:-1]
    profname = os.path.basename(profiledir)
    with open('{0}/profile.yaml'.format(profiledir)) as profileinfo:
        profile = yaml.safe_load(profileinfo)
    label = profile.get('label', profname)
    ostype = profile.get('ostype', 'linux')
    if ostype == 'linux':
        await update_boot_linux(profiledir, profile, label)
    elif ostype == 'esxi':
        await update_boot_esxi(profiledir, profile, label)
    elif ostype == 'windows':
        await update_boot_windows(profiledir, profile, label, initialimport)

async def update_boot_windows(profiledir, profile, label, initialimport):
    profname = os.path.basename(profiledir)
    try:
        await util.check_call(
            ['/usr/bin/genisoimage', '-o',
             '{0}/boot.iso'.format(profiledir), '-udf', '-b', 'dvd/etfsboot.com',
             '-no-emul-boot', '-eltorito-alt-boot', '-eltorito-boot',
             'dvd/efisys_noprompt.bin', '{0}/boot'.format(profiledir)], preexec_fn=relax_umask)
    except Exception:
        if initialimport:
            return
        raise

async def update_boot_esxi(profiledir, profile, label):
    profname = os.path.basename(profiledir)
    kernelargs = profile.get('kernelargs', '')
    oum = os.umask(0o22)
    bootcfg = open('{0}/distribution/BOOT.CFG'.format(profiledir), 'r').read()
    bootcfg = bootcfg.split('\n')
    newbootcfg = ''
    efibootcfg = ''
    filesneeded = []
    localabel = label
    if 'installation of' not in localabel:
        localabel = 'Confluent installation of {}'.format(localabel)
    for cfgline in bootcfg:
        if cfgline.startswith('title='):
            newbootcfg += 'title={0}\n'.format(localabel)
            efibootcfg += 'title={0}\n'.format(localabel)
        elif cfgline.startswith('kernelopt='):
            newbootcfg += 'kernelopt={0}\n'.format(kernelargs)
            efibootcfg += 'kernelopt={0}\n'.format(kernelargs)
        elif cfgline.startswith('kernel='):
            kern = cfgline.split('=', 1)[1]
            kern = kern.replace('/', '')
            newbootcfg += 'kernel={0}\n'.format(kern)
            efibootcfg += cfgline + '\n'
            filesneeded.append(kern)
        elif cfgline.startswith('modules='):
            modlist = cfgline.split('=', 1)[1]
            mods = modlist.split(' --- ')
            efibootcfg += 'modules=' + ' --- '.join(mods) + ' --- /initramfs/addons.tgz --- /site.tgz\n'
            mods = [x.replace('/', '') for x in mods]
            filesneeded.extend(mods)
            newbootcfg += 'modules=' + ' --- '.join(mods) + ' --- initramfs/addons.tgz --- site.tgz\n'
        else:
            newbootcfg += cfgline + '\n'
            efibootcfg += cfgline + '\n'
    makedirs('{0}/boot/efi/boot/'.format(profiledir), 0o755)
    bcfgout = os.open('{0}/boot/efi/boot/boot.cfg'.format(profiledir), os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    bcfg = os.fdopen(bcfgout, 'w')
    try:
        bcfg.write(efibootcfg)
    finally:
        bcfg.close()
    bcfgout = os.open('{0}/boot/boot.cfg'.format(profiledir), os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    bcfg = os.fdopen(bcfgout, 'w')
    try:
        bcfg.write(newbootcfg)
    finally:
        bcfg.close()
    symlink('/var/lib/confluent/public/site/initramfs.tgz',
               '{0}/boot/site.tgz'.format(profiledir))
    for fn in filesneeded:
        if fn.startswith('/'):
            fn = fn[1:]
        sourcefile = '{0}/distribution/{1}'.format(profiledir, fn)
        if not os.path.exists(sourcefile):
            sourcefile = '{0}/distribution/{1}'.format(profiledir, fn.upper())
        symlink(sourcefile, '{0}/boot/{1}'.format(profiledir, fn))
    symlink('{0}/distribution/EFI/BOOT/BOOTX64.EFI'.format(profiledir), '{0}/boot/efi/boot/bootx64.efi'.format(profiledir))
    if os.path.exists('{0}/distribution/EFI/BOOT/CRYPTO64.EFI'.format(profiledir)):
        symlink('{0}/distribution/EFI/BOOT/CRYPTO64.EFI'.format(profiledir), '{0}/boot/efi/boot/crypto64.efi'.format(profiledir))
    ipout = os.open(profiledir + '/boot.ipxe', os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    ipxeout = os.fdopen(ipout, 'w')
    try:
        os.umask(oum)
        ipxeout.write('#!ipxe\n')
        pname = os.path.split(profiledir)[-1]
        ipxeout.write(
            'chain boot/efi/boot/bootx64.efi -c /confluent-public/os/{0}/boot/boot.cfg'.format(pname))
    finally:
        ipxeout.close()
    shutil.copy(profiledir + '/boot.ipxe', profiledir + '/boot.ipxe.shim')
    await util.check_call(
        '/opt/confluent/bin/dir2img', '{0}/boot'.format(profiledir),
         '{0}/boot.img'.format(profiledir), profname, preexec_fn=relax_umask)


def find_glob(loc, fileglob):
    grubcfgs = []
    for cdir, _, fs in os.walk(loc):
        for f in fs:
            if fnmatch(f, fileglob):
                grubcfgs.append(os.path.join(cdir, f))
    return grubcfgs


async def update_boot_linux(profiledir, profile, label):
    profname = os.path.basename(profiledir)
    kernelargs = profile.get('kernelargs') or ''
    needefi = False
    for grubexe in glob.glob(profiledir + '/boot/efi/boot/grubx64.efi'):
        with open(grubexe, 'rb') as grubin:
            grubcontent = grubin.read()
            uaidx = grubcontent.find(b'User-Agent: GRUB 2.0')
            if uaidx > 0:
                grubcontent = grubcontent[uaidx:]
                cridx = grubcontent.find(b'\r')
                if cridx > 1:
                    grubcontent = grubcontent[:cridx]
                    grubver = grubcontent.split(b'~', 1)[0]
                    grubver = grubver.rsplit(b' ', 1)[-1]
                    grubver = grubver.split(b'.')
                    if len(grubver) > 1:
                        if int(grubver[0]) < 3 and int(grubver[1]) < 3:
                            needefi = True
    lincmd = 'linuxefi' if needefi else 'linux'
    initrdcmd = 'initrdefi' if needefi else 'initrd'
    grubcfg = "set timeout=0\nmenuentry '"
    grubcfg += label
    grubcfg += "' {\n    " + lincmd + " /kernel " + kernelargs + "\n"
    initrds = []
    for initramfs in glob.glob(profiledir + '/boot/initramfs/*.cpio'):
        initramfs = os.path.basename(initramfs)
        initrds.append(initramfs)
    for initramfs in os.listdir(profiledir + '/boot/initramfs'):
        if initramfs not in initrds and not os.path.isdir(os.path.join(profiledir + '/boot/initramfs/', initramfs)):
:
            initrds.append(initramfs)
    grubcfg += "    " + initrdcmd + " "
    for initramfs in initrds:
        grubcfg += " /initramfs/{0}".format(initramfs)
    grubcfg += "\n}\n"
    # well need to honor grubprefix path if different
    grubcfgpath = find_glob(profiledir + '/boot', 'grub.cfg')
    if not grubcfgpath:
        grubcfgpath = [
                profiledir + '/boot/efi/boot/grub.cfg',
                profiledir + '/boot/boot/grub/grub.cfg'
                ]
    for grubcfgpth in grubcfgpath:
        os.makedirs(os.path.dirname(grubcfgpth), 0o755, exist_ok=True)
        with open(grubcfgpth, 'w') as grubout:
            grubout.write(grubcfg)
    ipxeargs = kernelargs
    for initramfs in initrds:
        ipxeargs += " initrd=" + initramfs
    oum = os.umask(0o22)
    ipout = os.open(profiledir + '/boot.ipxe.shim', os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    ipxeout = os.fdopen(ipout, 'w')
    try:
        os.umask(oum)
        ipxeout.write('#!ipxe\n')
        ipxeout.write('imgfetch boot/kernel ' + ipxeargs + '\n')
        for initramfs in initrds:
            ipxeout.write('imgfetch boot/initramfs/{0}\n'.format(initramfs))
        for shimpossible in glob.glob(profiledir + '/boot/efi/boot/*'):
            for efidir in (profiledir + '/boot/efi', profiledir + '/boot/efi/boot'):
                mode = os.stat(efidir).st_mode
                if not mode & 0o001:
                    os.chmod(efidir, mode | 0o001)
            shimbasename = os.path.basename(shimpossible)
            if shimbasename.lower() in ('bootaa64.efi', 'bootx64.efi'):
                ipxeout.write('shim boot/efi/boot/{0}\n'.format(shimbasename))
        ipxeout.write('imgload kernel\nimgexec kernel\n')
    finally:
        ipxeout.close()
    oum = os.umask(0o22)
    ipout = os.open(profiledir + '/boot.ipxe', os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    ipxeout = os.fdopen(ipout, 'w')
    try:
        os.umask(oum)
        ipxeout.write('#!ipxe\n')
        ipxeout.write('imgfetch boot/kernel ' + ipxeargs + '\n')
        for initramfs in initrds:
            ipxeout.write('imgfetch boot/initramfs/{0}\n'.format(initramfs))
        ipxeout.write('imgload kernel\nimgexec kernel\n')
    finally:
        ipxeout.close()
    await util.check_call(
        '/opt/confluent/bin/dir2img', '{0}/boot'.format(profiledir),
         '{0}/boot.img'.format(profiledir), profname, preexec_fn=relax_umask)


def extract_entries(entries, flags=0, callback=None, totalsize=None, extractlist=None):
    """Extracts the given archive entries into the current directory.
    """
    buff, size, offset = c_void_p(), c_size_t(), c_longlong()
    buff_p, size_p, offset_p = byref(buff), byref(size), byref(offset)
    sizedone = 0
    printat = 0
    with libarchive.extract.new_archive_write_disk(flags) as write_p:
        for entry in entries:
            if str(entry).endswith('TRANS.TBL'):
                continue
            if extractlist:
                normname = str(entry).lower()
                for extent in extractlist:
                    if fnmatch(normname, extent):
                        break
                else:
                    continue
            write_header(write_p, entry._entry_p)
            read_p = entry._archive_p
            while 1:
                r = read_data_block(read_p, buff_p, size_p, offset_p)
                sizedone += size.value
                if callback and time.time() > printat:
                    callback({'progress': float(sizedone) / float(totalsize)})
                    printat = time.time() + 0.5
                if r == ARCHIVE_EOF:
                    break
                write_data_block(write_p, buff, size, offset)
            write_finish_entry(write_p)
            if os.path.isdir(str(entry)):
                # This directory must be world accessible for web server
                os.chmod(str(entry), 0o755)  # nosec
            else:
                os.chmod(str(entry), 0o644)
    if callback:
        callback({'progress': float(sizedone) / float(totalsize)})
    return float(sizedone) / float(totalsize)


def extract_udf(archfile, callback=lambda x: None):
    """Extracts a UDF archive from a file into the current directory."""
    dfd = os.dup(archfile.fileno())
    os.lseek(dfd, 0, 0)
    fp = os.fdopen(dfd, 'rb')
    udf = pycdlib.PyCdlib()
    udf.open_fp(fp)
    for dirent in udf.walk(udf_path='/'):
        for filent in dirent[2]:
            currfile = os.path.join(dirent[0], filent)
            relfile = currfile
            if currfile[0] == '/':
                relfile = currfile[1:]
            targfile = os.path.join('.', relfile)
            if os.path.exists(targfile):
                os.unlink(targfile)
            os.makedirs(os.path.dirname(targfile), exist_ok=True)
            udf.get_file_from_iso(targfile, udf_path=currfile)
    udf.close()
    fp.close()
    return True


def extract_file(archfile, flags=0, callback=lambda x: None, imginfo=(), extractlist=None, method=EXTRACT):
    """Extracts an archive from a file into the current directory."""
    if EXTRACTUDF & method:
        return extract_udf(archfile, callback)
    totalsize = 0
    for img in imginfo:
        if not imginfo[img]:
            continue
        totalsize += imginfo[img]
    dfd = os.dup(archfile.fileno())
    os.lseek(dfd, 0, 0)
    pctdone = 0
    try:
        with libarchive.fd_reader(dfd) as archive:
            pctdone = extract_entries(archive, flags, callback, totalsize,
                                      extractlist)
    finally:
        os.close(dfd)
    return pctdone


def check_openeuler(isoinfo):
    for entry in isoinfo[0]:
        if 'openEuler-release-24.03' in entry:
            ver = entry.split('-')[2]
            arch = entry.split('.')[-2]
            cat = 'el9'
            break
    else:
        return None
    return {'name': 'openeuler-{0}-{1}'.format(ver, arch), 'method': EXTRACT, 'category': cat}
def check_rocky(isoinfo):
    ver = None
    arch = None
    cat = None
    for entry in isoinfo[0]:
        if 'rocky-release-8' in entry:
            ver = entry.split('-')[2]
            arch = entry.split('.')[-2]
            cat = 'el8'
            break
        if 'rocky-release-9' in entry:
            ver = entry.split('-')[2]
            arch = entry.split('.')[-2]
            cat = 'el9'
            break
        if 'rocky-release-10' in entry:
            ver = entry.split('-')[2]
            arch = entry.split('.')[-2]
            cat = 'el10'
            break
    else:
        return None
    if arch == 'noarch' and '.discinfo' in isoinfo[1]:
        prodinfo = isoinfo[1]['.discinfo']
        arch = prodinfo.split(b'\n')[2]
        if not isinstance(arch, str):
            arch = arch.decode('utf-8')
    return {'name': 'rocky-{0}-{1}'.format(ver, arch), 'method': EXTRACT, 'category': cat}

fedoracatmap = {
        '41': 'el10',
        '42': 'el10',
}
def check_fedora(isoinfo):
    if '.discinfo' not in isoinfo[1]:
        return None
    prodinfo = isoinfo[1]['.discinfo']
    prodlines = prodinfo.split(b'\n')
    if len(prodlines) < 3:
        return None
    if not prodlines[1].split():
        return None
    prod = prodlines[1].split()[0]
    if prod != b'Fedora':
        return None
    arch = prodlines[2]
    ver = prodlines[1].split()[-1]
    if not isinstance(arch, str):
        arch = arch.decode('utf-8')
        ver = ver.decode('utf-8')
    if ver not in fedoracatmap:
        return None
    return {'name': 'fedora-{0}-{1}'.format(ver, arch), 'method': EXTRACT, 'category': fedoracatmap[ver]}

def check_alma(isoinfo):
    ver = None
    arch = None
    cat = None
    suffix = ""
    for entry in isoinfo[0]:
        if 'almalinux-release-8' in entry:
            ver = entry.split('-')[2]
            arch = entry.split('.')[-2]
            cat = 'el8'
            break
        elif 'almalinux-release-9' in entry:
            ver = entry.split('-')[2]
            arch = entry.split('.')[-2]
            cat = 'el9'
            break
        elif 'almalinux-release-10' in entry:
            ver = entry.split('-')[2]
            arch = entry.split('.')[-2]
            cat = 'el10'
            break
        elif 'almalinux-kitten-release-10' in entry:
            ver = entry.split('-')[3]
            arch = entry.split('.')[-2]
            cat = 'el10'
            suffix = '_kitten'
            break
    else:
        return None
    if arch == 'noarch' and '.discinfo' in isoinfo[1]:
        prodinfo = isoinfo[1]['.discinfo']
        arch = prodinfo.split(b'\n')[2]
        if not isinstance(arch, str):
            arch = arch.decode('utf-8')
    return {'name': 'alma{0}-{1}-{2}'.format(suffix, ver, arch), 'method': EXTRACT, 'category': cat}


def check_centos(isoinfo):
    ver = None
    arch = None
    cat = None
    isstream = ''
    for entry in isoinfo[0]:
        if 'centos-release-7' in entry:
            dotsplit = entry.split('.')
            arch = dotsplit[-2]
            ver = dotsplit[0].split('release-')[-1].replace('-', '.')
            cat = 'el7'
            break
        elif 'centos-release-8' in entry:
            ver = entry.split('-')[2]
            arch = entry.split('.')[-2]
            cat = 'el8'
            break
        elif 'centos-stream-release-8' in entry:
            ver = entry.split('-')[3]
            arch = entry.split('.')[-2]
            cat = 'el8'
            isstream = '_stream'
            break
        elif 'centos-stream-release-9' in entry:
            ver = entry.split('-')[3]
            arch = entry.split('.')[-2]
            cat = 'el9'
            isstream = '_stream'
            break
        elif 'centos-stream-release-10' in entry:
            ver = entry.split('-')[3]
            arch = entry.split('.')[-2]
            cat = 'el10'
            isstream = '_stream'
            break
        elif 'centos-linux-release-8' in entry:
            ver = entry.split('-')[3]
            arch = entry.split('.')[-2]
            cat = 'el8'
            break
    else:
        return None
    if arch == 'noarch' and '.discinfo' in isoinfo[1]:
        prodinfo = isoinfo[1]['.discinfo']
        arch = prodinfo.split(b'\n')[2]
        if not isinstance(arch, str):
            arch = arch.decode('utf-8')
    return {'name': 'centos{2}-{0}-{1}'.format(ver, arch, isstream), 'method': EXTRACT, 'category': cat}

def check_esxi(isoinfo):
    if '.DISCINFO' not in isoinfo[1]:
        return
    isesxi = False
    version = None
    for line in isoinfo[1]['.DISCINFO'].split(b'\n'):
        if b'ESXi' == line:
            isesxi = True
        if line.startswith(b'Version: '):
            _, version = line.split(b' ', 1)
            if not isinstance(version, str):
                version = version.decode('utf8')
    edition = ''
    if isesxi and version:
        if 'ISOLINUX.CFG' in isoinfo[1]:
            for line in isoinfo[1]['ISOLINUX.CFG'].split(b'\n'):
                if line.startswith(b'MENU TITLE'):
                   words = line.split()
                   if len(words) > 2:
                       edition = words[2].decode('utf8')
                       break
            if edition:
                for vnd in ('LNV', 'LVO', 'LVN'):
                   if edition.startswith(vnd):
                       edition = '_' + edition.split('-', 1)[1].strip()
                       break
                else:
                   edition = ''
        return {
            'name': 'esxi-{0}{1}'.format(version, edition),
            'method': EXTRACT,
            'category': 'esxi{0}'.format(version.split('.', 1)[0])
        }

def check_debian(isoinfo):
    if '.disk/info' not in isoinfo[1]:
        return None
    diskinfo = isoinfo[1]['.disk/info']
    diskbits = diskinfo.split(b' ')
    if diskbits[0] == b'Debian':
        if b'mini.iso' not in diskbits:
            raise Exception("Debian only supports the 'netboot mini.iso' type images")
        major = diskbits[2].decode()
        arch = diskbits[4].decode()
        buildtag = diskbits[-1].decode().strip() # 20230607+deb12u10
        minor = '0'
        if '+' in buildtag:
            _, variant = buildtag.split('+')
            variant = variant.replace('deb', '')
            if 'u' in variant:
                minor = variant.split('u')[1]
        version = '{0}.{1}'.format(major, minor)

        if arch != 'amd64':
            raise Exception("Unsupported debian architecture {}".format(arch))
        arch = 'x86_64'
        name = 'debian-{0}-{1}'.format(version, arch)
        major = int(major)
        if major > 12:
            category = 'debian13'
        else:
            category = 'debian'
        return {
            'name': name,
            'method': EXTRACT,
            'category': category,
        }


def check_ubuntu(isoinfo):
    if '.disk/info' not in isoinfo[1]:
        return None
    arch = None
    variant = None
    ver = None
    diskdefs = isoinfo[1]['.disk/info']
    for info in diskdefs.split(b'\n'):
        if not info:
            continue
        info = info.split(b' ')
        name = info[0].strip()
        ver = info[1].strip()
        arch = info[-2].strip()
        if name != b'Ubuntu-Server':
            return None
        if arch == b'amd64':
            arch = b'x86_64'
    if ver:
        if not isinstance(ver, str):
            ver = ver.decode('utf8')
        if not isinstance(arch, str):
            arch = arch.decode('utf8')
        major = '.'.join(ver.split('.', 2)[:2])
        if 'install/hwe-netboot/ubuntu-installer/amd64/linux' in isoinfo[0]:
            # debian-installer style amd64
            return {
                'name': 'ubuntu-{0}-{1}'.format(ver, arch),
                'method': EXTRACT,
                'category': 'ubuntu{0}'.format(major)}
        elif 'efi/boot/bootaa64.efi' in isoinfo[0] or 'EFI/boot/bootaa64.efi' in isoinfo[0]:
            exlist = ['casper/*vmlinuz', 'casper/*initrd',
                    'efi/boot/bootaa64.efi', 'efi/boot/grubaa64.efi'
                    ]
        else:
            exlist = ['casper/*vmlinuz', 'casper/*initrd', 
                    'efi/boot/bootx64.efi', 'efi/boot/grubx64.efi'
                    ]
        defprofile = '/opt/confluent/lib/osdeploy/ubuntu{0}'.format(major)
        if not os.path.exists(defprofile):
            return None
        return {'name': 'ubuntu-{0}-{1}'.format(ver, arch),
                'method': EXTRACT|COPY,
                'extractlist': exlist,
                'copyto': 'install.iso',
                'category': 'ubuntu{0}'.format(major)}


def check_sles(isoinfo):
    ver = None
    arch = 'x86_64'
    disk = None
    distro = ''
    if 'media.1/products' in isoinfo[1]:
        medianame = 'media.1/products'
    elif 'media.2/products' in isoinfo[1]:
        medianame = 'media.2/products'
    elif 'install/media.1/products' in isoinfo[1]:
        medianame = 'install/media.1/products'
    else:
        return None
    prodinfo = isoinfo[1][medianame]
    if not isinstance(prodinfo, str):
        prodinfo = prodinfo.decode('utf8')
    prodinfo = prodinfo.split('\n')
    hline = prodinfo[0].split(' ')
    ver = hline[-1].split('-')[0]
    major = ver.split('.', 2)[0]
    if hline[-1].startswith('15'):
        if hline[1] == 'openSUSE-Leap':
            distro = 'opensuse_leap'
        else:
            distro = 'sle'
        if hline[0] == '/' or 'boot' in isoinfo[0]:
            disk = '1'
        elif hline[0].startswith('/Module'):
            disk = '2'
    elif hline[-1].startswith('12'):
        if 'SLES' in hline[1]:
            distro = 'sles'
        if '.1' in medianame:
            disk = '1'
        elif '.2' in medianame:
            disk = '2'
    elif hline[-1].startswith('16'):
        if hline[1] in ('openSUSE', 'Leap'):
            distro = 'opensuse_leap'
        else:
            distro = 'sle'
        disk = '1'
    if disk and distro:
        category = 'suse{0}'.format(major)
        if not os.path.exists('/opt/confluent/lib/osdeploy/{0}'.format(category)):
            return None
        return {'name': '{0}-{1}-{2}'.format(distro, ver, arch),
                'method': EXTRACT, 'subname': disk,
                'category': 'suse{0}'.format(major)}
    return None


def _priv_check_oraclelinux(isoinfo):
    ver = None
    arch = None
    for entry in isoinfo[0]:
        if 'oraclelinux-release-' in entry and 'release-el7' not in entry:
            ver = entry.split('-')[2]
            arch = entry.split('.')[-2]
            break
    else:
        return None
    major = ver.split('.', 1)[0]
    return {'name': 'oraclelinux-{0}-{1}'.format(ver, arch), 'method': EXTRACT,
            'category': 'el{0}'.format(major)}


def fixup_coreos(targpath):
    # the efi boot image holds content that the init script would want
    # to mcopy, but the boot sector is malformed usually, so change it to 1
    # sector per track
    if os.path.exists(targpath + '/images/efiboot.img'):
        with open(targpath + '/images/efiboot.img', 'rb+') as bootimg:
            bootimg.seek(0x18)
            if bootimg.read != b'\x00\x00':
                bootimg.seek(0x18)
                bootimg.write(b'\x01')


def is_windows_executable(filename):
    with open(filename, 'rb') as f:
        header = f.read(2)
        if header == b'MZ':
            # seems to be DOS, but let's also make sure it is PE32
            f.seek(0x3c)
            pe_offset = f.read(4)
            offset = int.from_bytes(pe_offset, byteorder='little')
            f.seek(offset)
            pe_header = f.read(4)
            if pe_header == b'PE\x00\x00':
                return True
    return False


def fixup_windows(targpath):
    # windows needs the executable file to be executable, which samba
    # manifests as following the executable bit
    for root, _, files in os.walk(targpath):
        for fname in files:
            for ext in ('.exe', '.dll', '.sys', '.mui', '.efi'):
                if fname.endswith(ext):
                    fpath = os.path.join(root, fname)
                    if is_windows_executable(fpath):
                        st = os.stat(fpath)
                        os.chmod(fpath, st.st_mode | 0o111)

def check_coreos(isoinfo):
    arch = 'x86_64'  # TODO: would check magic of vmlinuz to see which arch
    if 'zipl.prm' in isoinfo[1]:
        prodinfo = isoinfo[1]['zipl.prm']
        if not isinstance(prodinfo, str):
            prodinfo = prodinfo.decode('utf8')
        for inf in prodinfo.split():
            if inf.startswith('coreos.liveiso=rhcos-'):
                ver = inf.split('-')[1]
                return {'name': 'rhcos-{0}-{1}'.format(ver, arch),
                        'method': EXTRACT, 'category': 'coreos'}
            elif inf.startswith('coreos.liveiso=fedora-coreos-'):
                ver = inf.split('-')[2]
                return {'name': 'fedoracoreos-{0}-{1}'.format(ver, arch),
                        'method': EXTRACT, 'category': 'coreos'}


def check_windows(isoinfo):
    idwbinfo = isoinfo[1].get('sources/idwbinfo.txt', b'')
    idwbinfo = idwbinfo.decode()
    idwbinfo = idwbinfo.split('\n')
    version = ''
    for line in idwbinfo:
        if 'BuildBranch=' in line:
            branch = line.strip().split('=')[1]
            if branch == 'rs5_release':
                version = '2019'
            elif branch == 'fe_release':
                version = '2022'
            elif branch == 'ge_release':
                version = '2025'
    category = f'windows{version}'
    if version:
        defprofile = '/opt/confluent/lib/osdeploy/{0}'.format(category)
        if not os.path.exists(defprofile):
            return None
        return {'name': 'windows-{0}-x86_64'.format(version), 'method': EXTRACTUDF, 'category': category}
    return None
        
def check_rhel(isoinfo):
    ver = None
    arch = None
    isoracle = _priv_check_oraclelinux(isoinfo)
    if isoracle:
        return isoracle
    for entry in isoinfo[0]:
        if 'redhat-release-7' in entry:
            dotsplit = entry.split('.')
            arch = dotsplit[-2]
            ver = dotsplit[0].split('release-')[-1].replace('-', '.')
            break
        elif 'redhat-release-server-7' in entry:
            dotsplit = entry.split('.')
            arch = dotsplit[-2]
            ver = dotsplit[0].split('release-server-')[-1].replace('-', '.')
            if '.' not in ver:
                minor = dotsplit[1].split('-', 1)[0]
                ver = ver + '.' + minor
            break
        elif 'redhat-release-8' in entry:
            ver = entry.split('-')[2]
            arch = entry.split('.')[-2]
            break
        elif 'redhat-release-9' in entry:
            ver = entry.split('-')[2]
            arch = entry.split('.')[-2]
            break
        elif 'redhat-release-10' in entry:
            ver = entry.split('-')[2]
            arch = entry.split('.')[-2]
            break
    else:
        if '.discinfo' in isoinfo[1]:
            prodinfo = isoinfo[1]['.discinfo']
            if not isinstance(prodinfo, str):
                prodinfo = prodinfo.decode('utf8')
                prodinfo = prodinfo.split('\n')
                if len(prodinfo) < 3:
                    return None
                arch = prodinfo[2]
                prodinfo = prodinfo[1].split(' ')
                if len(prodinfo) < 2 or prodinfo[0] != 'RHVH':
                    return None
                major = prodinfo[1].split('.')[0]
                cat = 'rhvh{0}'.format(major)
                return {'name': 'rhvh-{0}-{1}'.format(prodinfo[1], arch),
                        'method': EXTRACT, 'category': cat}
        return None
    major = ver.split('.', 1)[0]
    category = 'el{0}'.format(major)
    defprofile = '/opt/confluent/lib/osdeploy/{0}'.format(category)
    if not os.path.exists(defprofile):
        return None
    return {'name': 'rhel-{0}-{1}'.format(ver, arch), 'method': EXTRACT, 'category': category}

def fingerprint_initramfs(archive):
    curroffset = archive.tell()
    dfd = os.dup(archive.fileno())
    os.lseek(dfd, curroffset, 0)
    try:
        with libarchive.fd_reader(dfd) as reader:
            for ent in reader:
                if str(ent) == 'usr/lib/initrd-release':
                    osrelcontents = b''
                    for block in ent.get_blocks():
                        osrelcontents += bytes(block)
                    osrelease = osrelcontents.decode('utf-8').strip()
                    osid = ''
                    osver = ''
                    for line in osrelease.split('\n'):
                        if line.startswith('ID='):
                            osid = line.split('=', 1)[1].strip().strip('"')
                        if line.startswith('VERSION_ID='):
                            osver = line.split('=', 1)[1].strip().strip('"')
                    if osid and osver:
                        return (osid, osver)
    finally:
        os.close(dfd)
    return None


def scan_iso(archive):
    scanudf = False
    filesizes = {}
    filecontents = {}
    dfd = os.dup(archive.fileno())
    os.lseek(dfd, 0, 0)
    try:
        with libarchive.fd_reader(dfd, ) as reader:
            for ent in reader:
                if str(ent).endswith('TRANS.TBL'):
                    continue
                filesizes[str(ent)] = ent.size
                if str(ent) == 'README.TXT':
                    readmecontents = b''
                    for block in ent.get_blocks():
                        readmecontents += bytes(block)
                    if b'ISO-13346' in readmecontents:
                        scanudf = True
                if str(ent) in READFILES:
                    filecontents[str(ent)] = b''
                    for block in ent.get_blocks():
                        filecontents[str(ent)] += bytes(block)
        if scanudf:
            ndfd = os.dup(archive.fileno())
            os.lseek(ndfd, 0, 0)
            return scan_udf(ndfd)
    finally:
        os.close(dfd)
    return filesizes, filecontents

def scan_udf(dfd):
    fp = os.fdopen(dfd, 'rb')
    iso = pycdlib.PyCdlib()
    iso.open_fp(fp)
    imginfo = {}
    try:
        extracted = BytesIO()
        iso.get_file_from_iso_fp(extracted, udf_path='/sources/idwbinfo.txt')
        idwbinfo = extracted.getvalue()
        imginfo = {'sources/idwbinfo.txt': idwbinfo}
    except Exception:
        pass
    finally:
        iso.close()
        fp.close()
    return {}, imginfo


def parse_bfb(archive):
    currtype = 0
    # we want to find the initramfs image (id 63) and dig around to see the OS version
    while currtype != 63:
        currhdr = archive.read(24)
        if currhdr[:5] != b'Bf\x02\x13!':
            return None
        currsize = int.from_bytes(currhdr[8:12], byteorder='little')
        # currsize needs to be rounded up to nearest 8 byte boundary
        if currsize % 8:
            currsize += 8 - (currsize % 8)
        currtype = currhdr[7]
        if currtype == 63:
            ossig = fingerprint_initramfs(archive)
            if ossig:
                osinfo = {
                    'name': f'bluefield_{ossig[0]}-{ossig[1]}-aarch64',
                    'method': COPY,
                    'category': f'bluefield_{ossig[0]}{ossig[1]}'
                }
                if os.path.exists(f'/opt/confluent/lib/osdeploy/{osinfo["category"]}'):
                    return osinfo
        else:
            archive.seek(currsize, os.SEEK_CUR)
    return None

def get_first_name_from_tar(archive):
    archive.seek(0, 2)
    lng = archive.tell()
    if lng < 512:
        return None
    archive.seek(257)
    ustar = archive.read(5)
    if ustar != b'ustar':
        return None
    archive.seek(156)
    ftype = archive.read(1)
    if ftype == b'L':  # long name, need to go to the end
        archive.seek(128)
        size = int(archive.read(12).split(b'\x00', 1)[0], 8)
        blocks = size // 512
        if size % 512 > 0:
            blocks += 1
        if lng < 1024 + (blocks * 512):
            return None
        archive.seek(512)
        filename = archive.read(size).split(b'\x00', 1)[0]
        archive.seek(512 + (blocks * 512) + 156)
        ftype = archive.read(1)
    else:
        archive.seek(0)
        filename = archive.read(100).split(b'\x00', 1)[0]
    if ftype == b'5':
        ftype = 'directory'
    return filename.decode(), ftype

def scan_tar(archive):
    first_name = get_first_name_from_tar(archive)
    if not first_name:
        return None
    filename, ftype = first_name
    if ftype != 'directory':
        return None
    if not filename.startswith('public/os/'):
        return None
    profilename = filename.split('/', 3)[2]
    return {
        'name': profilename,
        'distribution': False,
        'method': UTAR
    }

def fingerprint(archive):
    archive.seek(0)
    header = archive.read(32768)
    archive.seek(32769)
    if archive.read(6) == b'CD001\x01':
        # ISO image
        isoinfo = scan_iso(archive)
        name = None
        for fun in globals():
            if fun.startswith('check_'):
                name = globals()[fun](isoinfo)
                if name:
                    return name, isoinfo[0], fun.replace('check_', '')
        return None
    elif len(header) >= 4 and header[:4] == b'Bf\x02\x13':
        # BFB payload for Bluefield
        archive.seek(0)
        imginfo = parse_bfb(archive)
        if imginfo:
            return imginfo, None, 'bluefield'
    elif len(header) >= 512 and header[257:262] == b'ustar':
        return scan_tar(archive), None, None
    else:
        sum = hashlib.sha256(header)
        if sum.digest() in HEADERSUMS:
            archive.seek(32768)
            chunk = archive.read(32768)
            while chunk:
                sum.update(chunk)
                chunk = archive.read(32768)
            imginfo = HASHPRINTS.get(sum.hexdigest(), None)
            if imginfo:
                return imginfo, None, None

async def extract_tar(archive, profilename, origprofilename, callback):
    if not origprofilename:
        origprofilename = profilename
    if not profilename:
        profilename = origprofilename
    for name in (profilename, origprofilename):
        if (not name or name in ('.', '..') or '/' in name or '\x00' in name):
            raise ValueError('Invalid profile name in tar archive')

    archive.seek(0, os.SEEK_END)
    totalsize = archive.tell()
    if not totalsize:
        raise ValueError('Empty tar archive')
    archive.seek(0)

    # we use stdin, because we might not have permission to reopen the archive we already have open
    args = [ 'tar', '-xf', '-' ]
    if profilename != origprofilename:
        args.extend((
            '--transform=s!^public/os/{0}!public/os/{1}!'.format(origprofilename, profilename),
            '--transform=s!^private/os/{0}!private/os/{1}!'.format(origprofilename, profilename),
        ))
    args.extend((
        '--', 'public/os/{0}'.format(origprofilename),
        'private/os/{0}'.format(origprofilename),
    ))
    proc = await asyncio.create_subprocess_exec(
        *args, cwd='/var/lib/confluent',
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.PIPE)

    async def feed_archive(callback):
        fedsize = 0
        try:
            while True:
                chunk = await asyncio.to_thread(archive.read, 1024 * 1024)
                if not chunk:
                    break
                proc.stdin.write(chunk)
                await proc.stdin.drain()
                fedsize += len(chunk)
                callback({'progress': min(float(fedsize) / totalsize, 0.99)})
        except (BrokenPipeError, ConnectionResetError):
            pass  # Report tar's exit status and stderr below.
        finally:
            proc.stdin.close()

    feeder = asyncio.create_task(feed_archive(callback))
    errors = []
    while True:
        line = await proc.stderr.readline()
        if not line:
            break
        errors.append(line.decode('utf-8', 'replace').strip())
    await feeder
    result = await proc.wait()
    if result:
        detail = ': ' + '; '.join(errors) if errors else ''
        raise RuntimeError('tar extraction failed with status {0}{1}'.format(
            result, detail))
    callback({'progress': 1.0})

async def import_image(filename, callback, backend=False, mfd=None, custtargpath=None, custdistpath=None, custname=''):
    if mfd:
        archive = os.fdopen(int(mfd), 'rb')
    else:
        archive = open(filename, 'rb')
    identity = await asyncio.to_thread(fingerprint, archive)
    if not identity:
        return -1
    identity, imginfo, funname = identity
    distpath = custdistpath
    if distpath is None:
        targpath = identity['name']
        distpath = '/var/lib/confluent/distributions/' + targpath
    if custtargpath is None:
        if identity.get('subname', None):
            targpath += '/' + identity['subname']
        targpath = '/var/lib/confluent/distributions/' + targpath
    else:
        targpath = custtargpath
    if targpath:
        try:
            os.makedirs(targpath, 0o755)
        except Exception as e:
            sys.stdout.write('ERROR:{0}\r'.format(str(e)))
    filename = os.path.abspath(filename)
    identity['importedfile'] = filename
    if targpath:
        os.chdir(targpath)
        if not backend:
            print('Importing OS to ' + targpath + ':')
    elif identity['method'] != UTAR:
        return -1
    callback({'progress': 0.0})
    pct = 0.0
    if EXTRACT & identity['method'] or EXTRACTUDF & identity['method']:
        pct = extract_file(archive, callback=callback, imginfo=imginfo,
                           extractlist=identity.get('extractlist', None), method=identity['method'])
    if UTAR & identity['method']:
        await extract_tar(archive, custname or identity['name'],
                          identity['name'], callback)
        pct = 1.0
    if COPY & identity['method']:
        basename = identity.get('copyto', os.path.basename(filename))
        targiso = os.path.join(targpath, basename)
        archive.seek(0, 2)
        totalsz = archive.tell()
        currsz = 0
        modpct = 1.0 - pct
        archive.seek(0, 0)
        printat = 0
        with open(targiso, 'wb') as targ:
            buf = archive.read(32768)
            while buf:
                currsz += len(buf)
                pgress = pct + ((float(currsz) / float(totalsz)) * modpct)
                if time.time() > printat:
                    callback({'progress': pgress})
                    printat = time.time() + 0.5
                targ.write(buf)
                buf = archive.read(32768)
    if targpath:
        with open(targpath + '/distinfo.yaml', 'w') as distinfo:
            distinfo.write(yaml.dump(identity, default_flow_style=False))
        if 'subname' in identity:
            del identity['subname']
        with open(distpath + '/distinfo.yaml', 'w') as distinfo:
            distinfo.write(yaml.dump(identity, default_flow_style=False))
    if 'fixup_{0}'.format(funname) in globals():
        globals()['fixup_{0}'.format(funname)](targpath)
    callback({'progress': 1.0})
    sys.stdout.write('\n')

def printit(info):
    sys.stdout.write('     \r{:.2f}%'.format(100 * info['progress']))
    sys.stdout.flush()


def list_distros():
    try:
        return sorted(os.listdir('/var/lib/confluent/distributions'))
    except FileNotFoundError:
        return []

def list_profiles():
    try:
        return sorted(os.listdir('/var/lib/confluent/public/os/'))
    except FileNotFoundError:
        return []

def get_profile_label(profile):
    with open('/var/lib/confluent/public/os/{0}/profile.yaml') as metadata:
        prof = yaml.safe_load(metadata)
    return prof.get('label', profile)

importing = {}


class ManifestMissing(Exception):
    pass

def copy_file(src, dst):
    newdir = os.path.dirname(dst)
    makedirs(newdir, 0o755)
    shutil.copy2(src, dst)

async def get_hash(fname):
    currhash = hashlib.sha512()
    with open(fname, 'rb') as currf:
        currd = currf.read(1048576)
        await asyncio.sleep(0)
        while currd:
            currhash.update(currd)
            currd = currf.read(1048576)
            await asyncio.sleep(0)

    return currhash.hexdigest()


async def rebase_profile(dirname):
    if dirname.startswith('/var/lib/confluent/public'):
        profiledir = dirname
    else:
        profiledir = '/var/lib/confluent/public/os/{0}'.format(dirname)
    festfile = os.path.join(profiledir, 'manifest.yaml')
    try:
        with open(festfile, 'r') as festfile:
            manifest = yaml.safe_load(festfile)
    except IOError:
        raise ManifestMissing()
    distdir = manifest['distdir']
    currhashes = await get_hashes(profiledir, distdir)
    newdisthashes = await get_hashes(distdir)
    olddisthashes = manifest['disthashes']
    customized = []
    newmanifest = []
    updated = []
    for updatecandidate in newdisthashes:
        newfilename = os.path.join(profiledir, updatecandidate)
        distfilename = os.path.join(distdir, updatecandidate)
        newdisthash = newdisthashes[updatecandidate]
        currhash = currhashes.get(updatecandidate, None)
        olddisthash = olddisthashes.get(updatecandidate, None)
        if not currhash:  # file does not exist yet
            copy_file(distfilename, newfilename)
            newmanifest.append(updatecandidate)
            updated.append(updatecandidate)
        elif currhash == newdisthash:
            newmanifest.append(updatecandidate)
        elif currhash != olddisthash:
            customized.append(updatecandidate)
        else:
            copy_file(distfilename, newfilename)
            updated.append(updatecandidate)
            newmanifest.append(updatecandidate)
    for nf in newmanifest:
        nfname = os.path.join(profiledir, nf)
        currhash = await get_hash(nfname)
        manifest['disthashes'][nf] = currhash
    with open('{0}/manifest.yaml'.format(profiledir), 'w') as yout:
            yout.write('# This manifest enables rebase to know original source of profile data and if any customizations have been done\n')
            yout.write(yaml.dump(manifest, default_flow_style=False))
    return updated, customized

    # if currhash == disthash:
    #      no update required, update manifest
    # elif currhash != olddisthash:
    #      customization detected, skip
    # else
    #      update required, manifest update



async def get_hashes(dirname, filterdir=None):
    filtermap = {}
    if filterdir:
        for dname, _, fnames in os.walk(filterdir):
            for fname in fnames:
                fullname = os.path.join(dname, fname)
                subname = fullname.replace(filterdir + '/', '')
                if os.path.isfile(fullname):
                    filtermap[subname] = True
    hashmap = {}
    for dname, _, fnames in os.walk(dirname):
        for fname in fnames:
            if fname == 'profile.yaml':
                continue
            fullname = os.path.join(dname, fname)
            subname = fullname.replace(dirname + '/', '')
            if filterdir and subname not in filtermap:
                continue
            if os.path.isfile(fullname):
                hashmap[subname] = await get_hash(fullname)
    return hashmap


async def generate_stock_profiles(defprofile, distpath, targpath, osname,
                            profilelist, customname):
    osd, osversion, arch = osname.split('-')
    bootupdates = []
    for prof in os.listdir('{0}/profiles'.format(defprofile)):
        srcname = '{0}/profiles/{1}'.format(defprofile, prof)
        if customname:
            profname = '{0}-{1}'.format(customname, prof)
        else:
            profname = '{0}-{1}'.format(osname, prof)
        dirname = '/var/lib/confluent/public/os/{0}'.format(profname)
        if os.path.exists(dirname):
            continue
        oumask = os.umask(0o22)
        shutil.copytree(srcname, dirname)
        hmap = await get_hashes(dirname, srcname)
        profdata = None
        try:
            os.makedirs('{0}/boot/initramfs'.format(dirname), 0o755)
        except OSError as e:
            if e.errno != 17:
                raise
        finally:
            os.umask(oumask)
        with open('{0}/profile.yaml'.format(dirname)) as yin:
            profdata = yin.read()
            profdata = profdata.replace('%%DISTRO%%', osd)
            profdata = profdata.replace('%%VERSION%%', osversion)
            profdata = profdata.replace('%%ARCH%%', arch)
            profdata = profdata.replace('%%PROFILE%%', profname)
        if profdata:
            with open('{0}/profile.yaml'.format(dirname), 'w') as yout:
                yout.write(profdata)
        with open('{0}/manifest.yaml'.format(dirname), 'w') as yout:
            yout.write('# This manifest enables rebase to know original source of profile data and if any customizations have been done\n')
            manifestdata = {'distdir': srcname, 'disthashes': hmap}
            yout.write(yaml.dump(manifestdata, default_flow_style=False))
        initrds = ['{0}/initramfs/{1}'.format(defprofile, initrd) for initrd in os.listdir('{0}/initramfs'.format(defprofile))]
        if os.path.exists('{0}/initramfs/{1}'.format(defprofile, arch)):
            initrds.extend(['{0}/initramfs/{1}/{2}'.format(defprofile, arch, initrd) for initrd in os.listdir('{0}/initramfs/{1}'.format(defprofile, arch))])
        elif arch == 'arm64' and os.path.exists('{0}/initramfs/aarch64'.format(defprofile)):
            initrds.extend(['{0}/initramfs/aarch64/{1}'.format(defprofile, initrd) for initrd in os.listdir('{0}/initramfs/aarch64'.format(defprofile))])
        for fullpath in initrds:
            initrd = os.path.basename(fullpath)
            if os.path.isdir(fullpath):
                continue
            if os.path.exists('{0}/boot/initramfs/{1}'.format(dirname, initrd)):
                os.remove('{0}/boot/initramfs/{1}'.format(dirname, initrd))
            os.symlink(fullpath,
                       '{0}/boot/initramfs/{1}'.format(dirname, initrd))
        os.symlink(
            '/var/lib/confluent/public/site/initramfs.cpio',
            '{0}/boot/initramfs/site.cpio'.format(dirname))
        os.symlink(distpath, '{0}/distribution'.format(dirname))
        await util.check_call(
            'sh', '{0}/initprofile.sh'.format(dirname),
             targpath, dirname, preexec_fn=relax_umask)
        bootupdates.append(tasks.spawn_task(update_boot(dirname, True)))
        profilelist.append(profname)
    for upd in bootupdates:
        await upd


class MediaImporter(object):

    async def init(self, media, cfm=None, customname=None, checkonly=False):
        self.worker = None
        if not os.path.exists('/var/lib/confluent/public'):
            raise exc.InvalidArgumentException(
                '`osdeploy initialize` must be executed before importing any media')
        self.profiles = []
        self.errors = []
        medfile = None
        self.medfile = None
        if cfm and media in cfm.clientfiles:
            self.medfile = cfm.clientfiles[media]
            medfile = self.medfile
        else:
            medfile = open(media, 'rb')
        try:
            identity = await asyncio.to_thread(fingerprint, medfile)
        finally:
            if not self.medfile:
                medfile.close()
        if not identity:
            raise exc.InvalidArgumentException('Unsupported Media')
        self.percent = 0.0
        identity, _, _ = identity
        self.phase = 'copying'
        if not identity:
            raise Exception('Unrecognized OS Media')
        self.customname = customname if customname else ''
        if customname:
            importkey = customname
        elif 'subname' in identity:
            importkey = '{0}-{1}'.format(identity['name'], identity['subname'])
        else:
            importkey = identity['name']
        if importkey in importing and not checkonly:
            raise Exception('Media import already in progress for this media')
        self.importkey = importkey
        self.osname = identity['name']
        self.oscategory = identity.get('category', None)
        if customname:
            targpath = customname
        else:
            targpath = identity['name']
        self.distpath = ''
        self.targpath = ''
        self.targets = []
        targpaths = []
        if identity.get('distribution', True):
            self.distpath = '/var/lib/confluent/distributions/' + targpath
            if identity.get('subname', None):  # subname is to indicate disk number in a media set
                targpath += '/' + identity['subname']
            self.targpath = '/var/lib/confluent/distributions/' + targpath
            targpaths = [self.targpath]
            self.targets = targpaths
        else:
            targpaths = [f'/var/lib/confluent/public/os/{targpath}', f'/var/lib/confluent/private/os/{targpath}']
            self.targets = targpaths
        for targ in targpaths:
            if os.path.exists(targ):
                errstr = '{0} already exists'.format(targ)
                if checkonly:
                    self.errors = [errstr]
                else:
                    raise Exception(errstr)
        if checkonly:
            return
        importing[importkey] = self
        self.filename = os.path.abspath(media)
        self.error = ''
        self.importer = tasks.spawn_task(self.importmedia())

    def stop(self):
        if self.worker and self.worker.returncode is None:
            self.worker.kill()

    @property
    def progress(self):
        return {'phase': self.phase, 'progress': self.percent, 'profiles': self.profiles, 'error': self.error}

    async def importmedia(self):
        if self.medfile:
            os.environ['CONFLUENT_MEDIAFD'] = '{0}'.format(self.medfile.fileno())
        self.worker = await asyncio.create_subprocess_exec(
            sys.executable, __file__, self.filename, '-b',
            self.targpath, self.distpath, self.customname,
            stdout=asyncio.subprocess.PIPE, close_fds=False)
        wkr = self.worker
        currline = b''
        while wkr.returncode is None:
            try:
                await asyncio.wait_for(wkr.wait(), 0.001)
            except asyncio.TimeoutError:
                pass
            nb = await wkr.stdout.read(128)
            currline += nb
            if b'\r' in currline:
                if b'ERROR:' in currline:
                    self.error = currline.replace(b'ERROR:', b'')
                    if not isinstance(self.error, str):
                        self.error = self.error.decode('utf8')
                    self.phase = 'error'
                    self.percent = 100.0
                    return
                elif b'%' in currline:
                    val = currline.split(b'%')[0].strip()
                    try:
                        self.percent = float(val)
                    except ValueError:
                        pass
                currline = b''
        a = await wkr.stdout.read(1)
        while a:
            currline += a
            if b'\r' in currline:
                if b'ERROR:' in currline:
                    self.error = currline.replace(b'ERROR:', b'')
                    if not isinstance(self.error, str):
                        self.error = self.error.decode('utf8')
                    self.phase = 'error'
                    self.percent = 100.0
                    return
                elif b'%' in currline:
                    val = currline.split(b'%')[0].strip()
                    try:
                        self.percent = float(val)
                    except ValueError:
                        pass
                currline = b''
            a = await wkr.stdout.read(1)
        if self.oscategory:
            defprofile = '/opt/confluent/lib/osdeploy/{0}'.format(
                self.oscategory)
            try:
                await generate_stock_profiles(defprofile, self.distpath, self.targpath,
                                        self.osname, self.profiles, self.customname)
            except Exception as e:
                self.phase = 'error'
                self.error = str(e)
                raise
        self.phase = 'complete'
        self.percent = 100.0


def list_importing():
    return [msg.ChildCollection(x) for x in importing]


def remove_importing(importkey):
    importing[importkey].stop()
    del importing[importkey]
    yield msg.DeletedResource('deployment/importing/{0}'.format(importkey))


def get_importing_status(importkey):
    yield msg.KeyValueData(importing[importkey].progress)


if __name__ == '__main__':
    os.umask(0o022)
    if len(sys.argv) > 2:
        mfd = os.environ.get('CONFLUENT_MEDIAFD', None)
        asyncio.run(import_image(sys.argv[1], callback=printit, backend=True, mfd=mfd, custtargpath=sys.argv[3], custdistpath=sys.argv[4], custname=sys.argv[5]))
    else:
        asyncio.run(import_image(sys.argv[1], callback=printit))
