'use strict';

const Homey = require('homey');
const { Camera365 } = require('../../lib/cam365');
const { wakeCamera } = require('../../lib/wake');

module.exports = class MyDriver extends Homey.Driver {

  /**
   * onInit is called when the driver is initialized.
   */
  async onInit() {
    this.log('MyDriver has been initialized');
    this._pairingDevice = null;
  }

  async onPair(session) {
    session.setHandler('list_devices', async () => this.onPairListDevices());

    session.setHandler('login', async (data) => {
      const camid = String((data && data.camid) || '').trim();
      const password = String((data && data.password) || '6666');
      this._pairingDevice = null;

      if (!camid) {
        return { success: false, error: 'INVALID' };
      }

      try {
        try {
          await wakeCamera({ did: camid });
        } catch (error) {
          this.log(`Camera wake registration skipped: ${error.message}`);
        }

        const cam = new Camera365({
          did: camid,
          user: 'admin',
          password,
          connectTimeout: 20000,
        });

        try {
          await cam.connect();
        } finally {
          cam.stop();
        }

        this._pairingDevice = {
          name: 'Camera',
          data: { id: cam.did },
          store: { password },
        };
        await session.showView('list_devices');
        return { success: true };
      } catch (error) {
        this.error(`Camera pairing failed: ${error.message}`);
        return { success: false, error: 'FAILED' };
      }
    });
  }

  async onPairListDevices() {
    const device = this._pairingDevice;
    if (!device || !device.data || typeof device.data.id !== 'string' || !device.data.id.length) {
      this.error('No connected camera is available to add');
      return [];
    }

    return [device];
  }

};
