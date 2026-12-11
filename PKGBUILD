# Maintainer: tak_0 <200241398+tak0dan@users.noreply.github.com>
pkgname=suspcheck
pkgver=2.0.0
pkgrel=1
pkgdesc="Checks AUR packages for malware patterns, known bad hosts and sanctioned sources before paru or yay builds them"
arch=('any')
url="https://github.com/tak0dan/suspcheck"
license=('GPL-3.0-or-later')
depends=('python' 'git' 'pacman')
optdepends=('paru: checked through PreBuildCommand' 'yay: checked through its AURPreInstall hook (yay 13)')
replaces=('suscheck')
conflicts=('suscheck')
backup=('etc/suspcheck/suspcheck.conf')
install=suspcheck.install
source=("$pkgname::git+$url.git#tag=v$pkgver")
sha256sums=('SKIP')

check() {
  cd "$pkgname"
  python3 -m unittest discover -s tests
}

package() {
  cd "$pkgname"
  install -Dm755 suspcheck "$pkgdir/usr/bin/suspcheck"
  ln -s suspcheck "$pkgdir/usr/bin/suspcheck-makepkg"
  install -Dm644 -t "$pkgdir/usr/share/suspcheck" data/*.txt
  install -Dm644 suspcheck.conf "$pkgdir/etc/suspcheck/suspcheck.conf"
  install -Dm644 suspcheck.hook "$pkgdir/usr/share/libalpm/hooks/90-suspcheck.hook"
  install -Dm644 -t "$pkgdir/usr/lib/systemd/system" systemd/suspcheck-update.{service,timer}
  install -Dm644 -t "$pkgdir/usr/lib/systemd/user" systemd/suspcheck-setup.service
  install -d "$pkgdir/usr/lib/systemd/system/timers.target.wants" "$pkgdir/usr/lib/systemd/user/default.target.wants"
  ln -s ../suspcheck-update.timer "$pkgdir/usr/lib/systemd/system/timers.target.wants/"
  ln -s ../suspcheck-setup.service "$pkgdir/usr/lib/systemd/user/default.target.wants/"
}
