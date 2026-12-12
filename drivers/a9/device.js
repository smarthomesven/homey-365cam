'use strict';

const Homey = require('homey');
const { Camera365 } = require('../../lib/cam365');
const { wakeCamera } = require('../../lib/wake');

module.exports = class MyDevice extends Homey.Device {

  /**
   * onInit is called when the device is initialized.
   */
  async onInit() {
    this.log('MyDevice has been initialized');
    this._id = this.getData().id;
    this._password = this.getStoreValue('password') || '6666';
    this._client = null;
    this._clientIdleTimer = null;
    this._snapshotPromise = null;
    this._snapshot = await this.homey.images.createImage();
    this._snapshot.setStream(async (stream) => {
      const jpeg = await this._getSnapshot();
      stream.end(jpeg);
    });
    await this.setCameraImage('snapshot', 'Snapshot', this._snapshot);
  }

  _createClient() {
    const client = new Camera365({
      did: this._id,
      user: 'admin',
      password: this._password,
      connectTimeout: 40000,
      log: (level, ...args) => {
        if (level === 'warn') {
          this.log(`[Cam365:${level}]`, ...args);
        }
      },
    });
    client.on('status', (status) => this.log(`Camera status: ${status}`));
    client.once('path', (path) => this.log(`Camera path established: ${path.kind}`));
    client.once('relaycam', () => this.log('Camera joined relay media path'));
    let firstFrameLogged = false;
    client.on('frame', (frame) => {
      if (firstFrameLogged) return;
      firstFrameLogged = true;
      this.log(`First camera frame: codec=${frame.codec}, type=${frame.type}, bytes=${frame.len}`);
    });
    return client;
  }

  _stopClient() {
    if (this._clientIdleTimer) {
      clearTimeout(this._clientIdleTimer);
      this._clientIdleTimer = null;
    }
    if (this._client) {
      this._client.stop();
      this._client = null;
    }
  }

  async _getSnapshot() {
    if (this._snapshotPromise) return this._snapshotPromise;

    if (this._clientIdleTimer) {
      clearTimeout(this._clientIdleTimer);
      this._clientIdleTimer = null;
    }

    const snapshotPromise = (async () => {
      let client = this._client;
      try {
        if (client && !client.connected) {
          client.stop();
          this._client = null;
          client = null;
        }

        if (!client) {
          try {
            const wake = await wakeCamera({ did: this._id });
            this.log(`Camera wake registration: ${wake.steps.map((step) => step.status).join('/')}`);
          } catch (error) {
            this.log(`Camera wake registration skipped: ${error.message}`);
          }
          client = this._createClient();
          this._client = client;
        }

        for (let attempt = 1; attempt <= 3; attempt++) {
          try {
            if (!client.connected) await client.connect();
            return await client.snapshot(15000);
          } catch (error) {
            if (attempt === 3) throw error;
            this.log(`Snapshot attempt ${attempt}/3 failed: ${error.message}; retrying in 5 seconds`);
            await new Promise((resolve) => setTimeout(resolve, 5000));
          }
        }
      } catch (error) {
        const details = client
          ? ` (status=${client.status}, connected=${client.connected}, frames=${client.frameCount})`
          : '';
        this.error(`Failed to get snapshot: ${error.message}${details}`);
        throw error;
      } finally {
        if (client && this._client === client) {
          this._clientIdleTimer = setTimeout(() => {
            if (this._client !== client) return;
            this._clientIdleTimer = null;
            this._client = null;
            client.stop();
            this.log('Camera client closed after 60 seconds idle');
          }, 60000);
        }
      }
    })();

    this._snapshotPromise = snapshotPromise;
    try {
      return await snapshotPromise;
    } finally {
      if (this._snapshotPromise === snapshotPromise) {
        this._snapshotPromise = null;
      }
    }
  }

  /**
   * onAdded is called when the user adds the device, called just after pairing.
   */
  async onAdded() {
    this.log('MyDevice has been added');
  }

  /**
   * onSettings is called when the user updates the device's settings.
   * @param {object} event the onSettings event data
   * @param {object} event.oldSettings The old settings object
   * @param {object} event.newSettings The new settings object
   * @param {string[]} event.changedKeys An array of keys changed since the previous version
   * @returns {Promise<string|void>} return a custom message that will be displayed
   */
  async onSettings({ oldSettings, newSettings, changedKeys }) {
    this.log('MyDevice settings where changed');
  }

  /**
   * onRenamed is called when the user updates the device's name.
   * This method can be used this to synchronise the name to the device.
   * @param {string} name The new name
   */
  async onRenamed(name) {
    this.log('MyDevice was renamed');
  }

  /**
   * onDeleted is called when the user deleted the device.
   */
  async onDeleted() {
    this.log('MyDevice has been deleted');
    this._stopClient();
  }

  async onUninit() {
    this._stopClient();
  }

};
