#include <QCoreApplication>
#include "common/common.h"
#include "hopping/hopping.h"
#include "capture/capture.h"
#include "attack/attack.h"
#include "db/db.h"
#include "db/sync/sync.h"

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);

    common::init();
    db::connect();
    hopping::start();
    capture::start();

    return QCoreApplication::exec();
}
